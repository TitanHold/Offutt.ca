#!/usr/bin/env python3
"""Static site, JSON-LD, AEO, and security-header verification for offutt.ca."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_FILES = [
    "index.html",
    "404.html",
    "assets/css/style.css",
    "assets/img/mark.svg",
    "assets/img/favicon.svg",
    "assets/img/apple-touch-icon.png",
    "assets/img/og-card.png",
    "_headers",
    "robots.txt",
    "sitemap.xml",
    "llms.txt",
    "llms-full.txt",
    "cfb97ad5cd02e4b3b622e87e62dbaeec.txt",
    "LICENSE",
    ".well-known/security.txt",
    ".well-known/mta-sts.txt",
]

FORBIDDEN_PATHS = [
    "_worker.js",
    "wrangler.toml",
    "wrangler.jsonc",
    "wrangler.json",
    "functions",
]

SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.IGNORECASE | re.DOTALL)
PAOLUCCI_NEAR_ENG_RE = re.compile(
    r"(?:paolucci.{0,180}\bengineers?\b|\bengineers?\b.{0,180}paolucci)",
    re.IGNORECASE | re.DOTALL,
)
TITLE_ENG_RE = re.compile(
    r"\b(?:software|systems|security|hardware|firmware|lead|principal|staff|chief)\s+engineers?\b",
    re.IGNORECASE,
)


def validate_scripts(html_name: str, txt: str, errors: list[str]) -> None:
    stripped = txt
    for match in SCRIPT_TAG_RE.finditer(txt):
        attrs = match.group(1).strip()
        body = match.group(2).strip()
        if attrs.lower() != 'type="application/ld+json"':
            errors.append(
                f"{html_name}: executable or non-JSON-LD <script> not allowed (attrs={attrs!r})"
            )
            continue
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError as exc:
            errors.append(f"{html_name}: invalid JSON-LD block: {exc}")
            continue
        if not isinstance(parsed, dict) or "@context" not in parsed:
            errors.append(f"{html_name}: JSON-LD block missing @context object")
    stripped = SCRIPT_TAG_RE.sub("", stripped)
    if re.search(r"<script\b", stripped, re.IGNORECASE):
        errors.append(f"{html_name}: malformed or unclosed <script> tag")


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
            "/llms.txt",
            "/llms-full.txt",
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
        raw = html_file.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{html_file.name}: UTF-8 BOM is prohibited")
        txt = raw.decode("utf-8")
        validate_scripts(html_file.name, txt, errors)
        if html_file.name == "404.html" and "noindex" not in txt:
            errors.append("404.html: missing <meta name='robots' content='noindex'>")
        if re.search(r"\sstyle\s*=", txt, re.IGNORECASE):
            errors.append(f"{html_file.name}: inline style= attribute violates style-src 'self'")
        if re.search(r"https?://fonts\.(googleapis|gstatic)\.com|cdn\.jsdelivr\.net|unpkg\.com", txt, re.IGNORECASE):
            errors.append(f"{html_file.name}: external CDN/font reference forbidden")
        for ref in re.findall(r'(?:src|href)="(/assets/[^"#?]+)"', txt):
            if not (ROOT / ref.lstrip("/")).is_file():
                errors.append(f"{html_file.name}: referenced asset missing: {ref}")

    text_exts = {".html", ".md", ".svg", ".css", ".txt", ".xml", ".yml", ".yaml"}
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or ".git" in path.parts:
            continue
        if path.suffix.lower() not in text_exts and path.name != "_headers":
            continue
        rel = path.relative_to(ROOT).as_posix()
        raw = path.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{rel}: UTF-8 BOM is prohibited")
        plain = re.sub(r"<[^>]+>", " ", raw.decode("utf-8"))
        if PAOLUCCI_NEAR_ENG_RE.search(plain):
            errors.append(f"{rel}: protected title violation ('engineer' near Paolucci)")
        if TITLE_ENG_RE.search(plain):
            errors.append(f"{rel}: prohibited compound title containing 'engineer'")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print("OK: offutt.ca static site verification passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
