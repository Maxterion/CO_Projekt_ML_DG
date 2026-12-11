"""Tworzy czyste archiwum ZIP do oddania projektu bez .env, .venv, .git i __pycache__."""

from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

EXCLUDED_DIRS = {".venv", "venv", ".git", "__pycache__", ".pytest_cache", ".cache", "node_modules"}
EXCLUDED_FILES = {".env", ".env.local"}


def build_submission_zip(output_name: str) -> Path:
    out_path = PROJECT_ROOT.parent / output_name
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(PROJECT_ROOT.rglob("*")):
            rel = item.relative_to(PROJECT_ROOT)
            if any(part in EXCLUDED_DIRS for part in rel.parts):
                continue
            if item.name in EXCLUDED_FILES or item.suffix.lower() in {".pyc", ".key", ".pem", ".zip"}:
                continue
            if item.is_file():
                zf.write(item, arcname=str(Path(PROJECT_ROOT.name) / rel))
    return out_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Pakuje projekt do archiwum ZIP na Teams.")
    parser.add_argument(
        "--output",
        default="Latek_Partner_CO_projekt_jezykowy.zip",
        help="Nazwa wynikowego archiwum ZIP zapisanego na Pulpicie.",
    )
    args = parser.parse_args()
    archive_path = build_submission_zip(args.output)
    print(f"Utworzono czyste archiwum ZIP: {archive_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
