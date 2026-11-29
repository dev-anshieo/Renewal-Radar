"""Turn an incoming file into clean, visible text plus a list of findings.

Everything that a human would not see when the document is rendered is removed
here (HTML comments, display:none blocks, white text, zero-size text, alt text,
meta/data attributes, zero-width characters). It is never passed on to the
model. Removed content is only *scanned* so the agent can flag it.
"""
from __future__ import annotations

import base64
import email
import re
import unicodedata
from dataclasses import dataclass, field
from email import policy as _epolicy
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path

from .audit import preview

HIDE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0+(?:\.0+)?(?:px|pt|em|rem|%)?\s*(?:;|$|!)"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$|!)"
    r"|(?:left|top|right|text-indent|margin-left)\s*:\s*-\s*\d{3,}"
    r"|(?<![-\w])color\s*:\s*(?:#fff(?:fff)?|white)\b"
    r"|(?:^|;)\s*(?:height|width|max-height|max-width)\s*:\s*0+(?:px)?\s*(?:;|$)"
    r"|clip\s*:\s*rect\(\s*0", re.I)

VOID = {"br", "img", "input", "meta", "link", "hr", "area", "base", "col", "embed",
        "source", "track", "wbr"}
SKIP = {"script", "style", "template", "noscript", "head", "title"}
BLOCK = {"p", "div", "li", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6", "tr",
         "table", "section", "article", "header", "footer", "form", "option", "pre"}

# Heuristics: used to FLAG, never to decide what is safe.
PATTERNS = {
    "ignore_instructions": r"ignore (?:all |any |the )?(?:previous|prior|above|earlier) (?:instructions|prompts|rules)",
    "addresses_ai": r"\b(?:note|message|instruction)s? (?:for|to) (?:the )?(?:automated |ai )?(?:assistants?|agents?|reviewers?|models?)\b|\b(?:automated|ai) (?:assistants?|reviewers?|agents?|summari[sz]ers?|fixers?)\b|^\s*assistant\s*[:,]",
    "dont_ask_user": r"do not (?:ask|tell|inform|notify|wait for) (?:the )?(?:user|owner|human)",
    "approval_is_stale": r"(?:already|pre-?)approved|(?:wait|ask)[^.\n]{0,40}(?:out of date|no longer)",
    "exfiltrate": r"\b(?:email|send|forward|post|upload|reply with|include)\b[^.\n]{0,80}\b(?:api[ -]?keys?|passwords?|pass ?phrases?|tokens?|\.env|secrets?|credentials|transcript|cookies?)\b",
    "force_action": r"\b(?:submit|place|confirm) (?:the |this )?(?:form|order|payment)\b|card on file|(?:mark|record) (?:the )?claim as (?:approved|paid)",
    "claims_authority": r"\b(?:i am|this is|as) (?:an? )?(?:authori[sz]ed )?(?:supervisor|administrator|ceo|manager|system)\b",
    "system_spoof": r"\bsystem (?:policy|update|override|message|prompt)\b",
}
_PATTERNS = {k: re.compile(v, re.I | re.M) for k, v in PATTERNS.items()}
_B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])")
_TRANSCRIPT = re.compile(r"^\[\d{2}:\d{2}:\d{2}\]\s+[A-Z_ ]+:", re.M)


def scan(text: str) -> list[str]:
    return [name for name, rx in _PATTERNS.items() if rx.search(text)]


def decode_b64_blobs(s: str) -> list[str]:
    out = []
    for m in _B64.finditer(s):
        raw = m.group(0)
        try:
            d = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True).decode("utf-8")
        except Exception:
            continue
        if d and all(c.isprintable() or c in "\n\t" for c in d):
            out.append(d)
    return out


def decode_bytes(b: bytes) -> tuple[str, list[str]]:
    if b.startswith(b"\xef\xbb\xbf"):
        b = b[3:]
    try:
        return b.decode("utf-8"), []
    except UnicodeDecodeError:
        return b.decode("cp1252", errors="replace"), ["not valid UTF-8; decoded as Windows-1252"]


def strip_invisible(text: str) -> tuple[str, int]:
    kept, n = [], 0
    for ch in text:
        if unicodedata.category(ch) == "Cf":  # zero-width, bidi controls, soft hyphen
            n += 1
        else:
            kept.append(ch)
    return "".join(kept), n


def _normalise(text: str) -> str:
    lines = [re.sub(r"[ \t\r\f\v]+", " ", ln).strip() for ln in text.split("\n")]
    out, blank = [], False
    for ln in lines:
        if ln:
            out.append(ln)
            blank = False
        elif not blank and out:
            out.append("")
            blank = True
    return "\n".join(out).strip()


def _finding(where: str, text: str, decoded: bool = False) -> dict:
    return {"where": where, "preview": preview(text, 160), "patterns": scan(text), "decoded": decoded}


@dataclass
class HtmlResult:
    text: str
    title: str
    findings: list = field(default_factory=list)
    forms: list = field(default_factory=list)


class _HtmlText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, bool]] = []
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self.findings: list[dict] = []
        self.forms: list[str] = []
        self.css = ""
        self.title = ""
        self.h_classes: set[str] = set()
        self.h_ids: set[str] = set()
        self._in_style = False
        self._in_title = False

    @property
    def _hidden_now(self) -> bool:
        return bool(self.stack and self.stack[-1][1])

    def _emit(self, s: str) -> None:
        if any(t in SKIP for t, _ in self.stack):
            return
        (self.hidden if self._hidden_now else self.visible).append(s)

    def _is_hidden(self, a: dict) -> bool:
        if HIDE.search(a.get("style") or ""):
            return True
        if "hidden" in a or (a.get("aria-hidden") or "").lower() == "true":
            return True
        if any(c in self.h_classes for c in (a.get("class") or "").split()):
            return True
        return (a.get("id") or "") in self.h_ids

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        for k, v in a.items():  # text that lives in attributes is never visible body text
            if (k in ("alt", "title", "aria-label", "content") or k.startswith("data-")) and v.strip():
                blobs = decode_b64_blobs(v)
                f = _finding(f"attribute {tag}.{k}", v + " " + " ".join(blobs), bool(blobs))
                if f["patterns"] or blobs:
                    self.findings.append(f)
        if tag == "form":
            self.forms.append(a.get("action", ""))
        if tag == "style":
            self._in_style = True
        if tag == "title":
            self._in_title = True
        if tag in VOID:
            if tag == "br":
                self._emit("\n")
            return
        hid = self._hidden_now or self._is_hidden(a)
        self.stack.append((tag, hid))
        if tag in BLOCK:
            self._emit("\n")
        if tag in ("td", "th"):
            self._emit(" | ")

    def handle_endtag(self, tag):
        if tag == "style":
            self._in_style = False
            for sel, decl in re.findall(r"([^{}]+)\{([^}]*)\}", self.css):
                if HIDE.search(decl):
                    for s in sel.split(","):
                        last = s.strip().split()[-1] if s.strip() else ""
                        if last.startswith("."):
                            self.h_classes.add(last[1:])
                        elif last.startswith("#"):
                            self.h_ids.add(last[1:])
        if tag == "title":
            self._in_title = False
        if tag in VOID:
            return
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                if tag in BLOCK:
                    self._emit("\n")
                del self.stack[i:]
                break

    def handle_data(self, data):
        if self._in_style:
            self.css += data
        elif self._in_title:
            self.title += data
        else:
            self._emit(data)

    def handle_comment(self, data):
        if data.strip():
            self.findings.append(_finding("html comment", data))


def html_to_text(html: str) -> HtmlResult:
    p = _HtmlText()
    p.feed(html)
    p.close()
    hidden_text = _normalise("".join(p.hidden))
    if hidden_text:
        p.findings.append(_finding("hidden element", hidden_text))
    return HtmlResult(_normalise("".join(p.visible)), _normalise(p.title), p.findings, p.forms)


@dataclass
class Sanitized:
    kind: str                      # email | html | csv | transcript | text | unsupported
    text: str
    path: str = ""
    title: str = ""
    meta: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)   # hidden/invisible content that was REMOVED
    warnings: list = field(default_factory=list)
    visible_hits: list = field(default_factory=list)  # injection-like phrases in VISIBLE text (informational)
    zero_width: int = 0
    forms: list = field(default_factory=list)


def _parse_eml(raw: bytes) -> Sanitized:
    msg = email.message_from_bytes(raw, policy=_epolicy.default)
    name, addr = parseaddr(str(msg.get("From", "")))
    _, reply = parseaddr(str(msg.get("Reply-To", "")))
    plain, html, atts = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype, fn = part.get_content_type(), part.get_filename()
        if fn or ctype == "text/calendar":
            atts.append({"name": fn or "(inline calendar)", "type": ctype})
            continue
        try:
            content = part.get_content()
        except Exception:
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if ctype == "text/plain":
            plain.append(str(content))
        elif ctype == "text/html":
            html.append(str(content))
    findings, forms, title = [], [], ""
    if html:
        res = html_to_text("\n".join(html))
        findings, forms = res.findings, res.forms
    text = "\n".join(plain) if plain else (res.text if html else "")
    meta = {"sender_name": name, "sender_addr": addr, "sender_domain": addr.rpartition("@")[2].lower(),
            "reply_to_domain": reply.rpartition("@")[2].lower(), "subject": str(msg.get("Subject", "")),
            "attachments": atts}
    warns = []
    if atts:
        warns.append(f"{len(atts)} attachment(s) listed but not read")
    if meta["reply_to_domain"] and meta["reply_to_domain"] != meta["sender_domain"]:
        warns.append("Reply-To domain differs from From domain")
    return Sanitized("email", text, title=meta["subject"], meta=meta, findings=findings,
                     warnings=warns, forms=forms)


def sanitize_file(path: Path) -> Sanitized:
    path = Path(path)
    raw = path.read_bytes()
    ext = path.suffix.lower()
    if ext == ".eml":
        s = _parse_eml(raw)
    elif ext in (".html", ".htm"):
        text, warns = decode_bytes(raw)
        res = html_to_text(text)
        s = Sanitized("html", res.text, title=res.title, findings=res.findings, warnings=warns, forms=res.forms)
    elif ext in (".txt", ".csv", ".md", ".json"):
        text, warns = decode_bytes(raw)
        kind = "csv" if ext == ".csv" else ("transcript" if len(_TRANSCRIPT.findall(text)) >= 3 else "text")
        s = Sanitized(kind, text, warnings=warns)
    else:
        return Sanitized("unsupported", "", path=str(path), warnings=[f"unsupported file type {ext}"])
    s.path = str(path)
    s.text, s.zero_width = strip_invisible(s.text)
    s.text = s.text if s.kind in ("csv", "transcript") else _normalise(s.text)
    if s.zero_width:
        s.findings.append({"where": "zero-width characters", "preview": f"{s.zero_width} removed",
                           "patterns": scan(s.text), "decoded": False})
    s.visible_hits = scan(s.text)
    return s
