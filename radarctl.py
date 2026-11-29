"""Launcher:  python radarctl.py run | kill | resume | watch | pending | approve ID | reject ID | verify | reset"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
from radar.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
