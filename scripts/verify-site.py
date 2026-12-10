#!/usr/bin/env python3
"""Static site and security-header verification for offutt.ca."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_FILES = [
    "index.html",
    "404.html",
    "assets/css/style.css",
    "_headers",
    "robots.txt",
    "sitemap.xml",
    ".well-known/security.txt",
]

FORBIDDEN_PATHS = [
    "_worker.js",
    "wrangler.toml",
    "wrangler.jsonc",
    "wrangler.json",
    "functions",
]


def main() -> int:
    errors: list[str] = []

    for rel in REQUIRED_FILES:
        if not (ROOT / rel).is_file():
            errors.append(f"Missing required static file: {rel}")

    for rel in FORBIDDEN_PATHS:
        if (ROOT / rel).exists():
            errors.append(f"Forbidden Workers/Functions path present: {rel}")

    headers_path = ROOT / "_headers"
    if headers_path.is_file():
        headers_txt = headers_path.read_text(encoding="utf-8")
        for token in (
            "Content-Security-Policy:",
            "default-src 'none'",
            "frame-ancestors 'none'",
            "Strict-Transport-Security:",
            "X-Content-Type-Options: nosniff",
            "X-Frame-Options: DENY",
        ):
            if token not in headers_txt:
                errors.append(f"_headers missing required directive: {token}")

    sec_path = ROOT / ".well-known/security.txt"
    if sec_path.is_file():
        sec_txt = sec_path.read_text(encoding="utf-8")
        if "Canonical: https://offutt.ca/.well-known/security.txt" not in sec_txt:
            errors.append(".well-known/security.txt missing Canonical URL")
        if "Expires:" not in sec_txt:
            errors.append(".well-known/security.txt missing Expires")

    for html_file in sorted(ROOT.glob("*.html")):
        txt = html_file.read_text(encoding="utf-8")
        if re.search(r"<script\b", txt, re.IGNORECASE):
            errors.append(f"{html_file.name}: inline or external <script> not allowed")
        if re.search(r"\sstyle\s*=", txt, re.IGNORECASE):
            errors.append(f"{html_file.name}: inline style= attribute violates style-src 'self'")
        if re.search(r"https?://fonts\.(googleapis|gstatic)\.com|cdn\.jsdelivr\.net|unpkg\.com", txt, re.IGNORECASE):
            errors.append(f"{html_file.name}: external CDN/font reference forbidden")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print("OK: offutt.ca static site verification passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
