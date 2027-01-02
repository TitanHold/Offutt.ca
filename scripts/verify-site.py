#!/usr/bin/env python3
"""Static site, JSON-LD, AEO, and security-header verification for offutt.ca."""

from __future__ import annotations

from datetime import datetime, timezone
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent

INDEXNOW_KEY_FILE = "cfb97ad5cd02e4b3b622e87e62dbaeec.txt"
INDEXNOW_KEY_RE = re.compile(r"^[a-f0-9]{32}$")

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
    INDEXNOW_KEY_FILE,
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

EXT_URL_RE = re.compile(r"(?:https?://|//|javascript:|data:text/html)", re.IGNORECASE)
CSS_EXT_URL_RE = re.compile(r"url\(\s*['\"]?\s*(?:https?:|//|javascript:)", re.IGNORECASE)
CSS_IMPORT_RE = re.compile(r"@import\s+", re.IGNORECASE)
PAOLUCCI_NEAR_ENG_RE = re.compile(
    r"(?:paolucci.{0,180}\bengineers?\b|\bengineers?\b.{0,180}paolucci)",
    re.IGNORECASE | re.DOTALL,
)
TITLE_ENG_RE = re.compile(
    r"\b(?:software|systems|security|hardware|firmware|lead|principal|staff|chief)\s+engineers?\b",
    re.IGNORECASE,
)


class _HtmlAttributeAuditor(HTMLParser):
    """Inspect HTML tags for inline style/event attributes violating strict CSP."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.inline_events: list[tuple[int, str, str]] = []
        self.inline_styles: list[tuple[int, str]] = []
        self.refs: list[tuple[int, str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lineno = self.getpos()[0]
        tag_l = tag.lower()
        for attr_name, attr_val in attrs:
            lower = attr_name.lower()
            if lower == "style":
                self.inline_styles.append((lineno, tag_l))
            elif lower.startswith("on") and len(lower) > 2:
                self.inline_events.append((lineno, tag_l, lower))
            if lower in ("href", "src") and attr_val and attr_val.strip():
                self.refs.append((lineno, tag_l, attr_val.strip()))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


class _ScriptTagValidator(HTMLParser):
    """Validate that HTML only contains well-formed JSON-LD <script> blocks."""

    def __init__(self, html_name: str, errors: list[str]) -> None:
        super().__init__(convert_charrefs=False)
        self._html_name = html_name
        self._errors = errors
        self._in_script = False
        self._script_is_json_ld = False
        self._script_body: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        if self._in_script:
            self._errors.append(f"{self._html_name}: malformed or unclosed <script> tag")
        self._in_script = True
        self._script_body = []
        norm_attrs = [(name.lower(), (val or "").strip()) for name, val in attrs]
        if (
            len(norm_attrs) == 1
            and norm_attrs[0][0] == "type"
            and norm_attrs[0][1].lower() == "application/ld+json"
        ):
            self._script_is_json_ld = True
        else:
            self._script_is_json_ld = False
            self._errors.append(
                f"{self._html_name}: executable or non-JSON-LD <script> not allowed (attrs={attrs!r})"
            )

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        self._errors.append(
            f"{self._html_name}: malformed self-closing <script> tag not allowed (attrs={attrs!r})"
        )

    def handle_data(self, data: str) -> None:
        if self._in_script and self._script_is_json_ld:
            self._script_body.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() != "script":
            return
        if not self._in_script:
            self._errors.append(f"{self._html_name}: malformed or unclosed <script> tag")
            return
        if self._script_is_json_ld:
            body = "".join(self._script_body).strip()
            try:
                parsed = json.loads(body)
            except json.JSONDecodeError as exc:
                self._errors.append(f"{self._html_name}: invalid JSON-LD block: {exc}")
            else:
                if not isinstance(parsed, dict) or "@context" not in parsed:
                    self._errors.append(f"{self._html_name}: JSON-LD block missing @context object")
        self._in_script = False
        self._script_is_json_ld = False
        self._script_body = []

    def finalize(self) -> None:
        trailing_unclosed_tag = self.rawdata.lstrip().lower().startswith("<script")
        self.close()
        if self._in_script or trailing_unclosed_tag:
            self._errors.append(f"{self._html_name}: malformed or unclosed <script> tag")


def validate_scripts(html_name: str, txt: str, errors: list[str]) -> None:
    validator = _ScriptTagValidator(html_name, errors)
    validator.feed(txt)
    validator.finalize()


def validate_html_attributes(html_name: str, txt: str, errors: list[str], root: Path | None = None) -> None:
    auditor = _HtmlAttributeAuditor()
    auditor.feed(txt)
    auditor.close()
    for lineno, tag in auditor.inline_styles:
        errors.append(f"{html_name}:{lineno}: inline style= attribute on <{tag}> violates style-src 'self'")
    for lineno, tag, attr in auditor.inline_events:
        errors.append(f"{html_name}:{lineno}: inline event handler '{attr}' on <{tag}> violates strict CSP")
    root_resolved = root.resolve() if root is not None else None
    for lineno, tag, ref in auditor.refs:
        parts = urlsplit(ref)
        scheme = parts.scheme.lower()
        if scheme in ("javascript", "data", "vbscript"):
            errors.append(f"{html_name}:{lineno}: prohibited {scheme}: URI on <{tag}>: {ref!r}")
            continue
        if root_resolved is None or scheme in ("mailto", "tel") or parts.netloc:
            continue
        if parts.path.startswith("/assets/"):
            cand = root_resolved / unquote(parts.path).lstrip("/")
            try:
                if not cand.resolve().is_relative_to(root_resolved) or not cand.resolve().is_file():
                    errors.append(f"{html_name}: referenced asset missing: {parts.path}")
            except (OSError, ValueError):
                errors.append(f"{html_name}: invalid asset path: {parts.path}")


def validate_css(css_path: Path, root: Path, errors: list[str]) -> None:
    css_txt = css_path.read_text(encoding="utf-8")
    rel = css_path.relative_to(root).as_posix()
    if CSS_EXT_URL_RE.search(css_txt):
        errors.append(f"{rel}: external or active url() reference violates self-only CSP")
    if CSS_IMPORT_RE.search(css_txt):
        errors.append(f"{rel}: @import is prohibited; link local stylesheets directly")
    for ref in re.findall(r"url\(\s*['\"]?(/assets/[^'\")]+)", css_txt):
        if not (root / ref.lstrip("/")).is_file():
            errors.append(f"{rel}: referenced asset missing: {ref}")


def validate_svg(svg_path: Path, root: Path, errors: list[str]) -> None:
    rel = svg_path.relative_to(root).as_posix()
    txt = svg_path.read_text(encoding="utf-8")
    try:
        elem_root = ET.fromstring(txt)
    except ET.ParseError as exc:
        errors.append(f"{rel}: invalid SVG XML: {exc}")
        return
    if elem_root.tag not in ("svg", "{http://www.w3.org/2000/svg}svg"):
        errors.append(f"{rel}: unexpected SVG root tag {elem_root.tag!r}")
    for elem in elem_root.iter():
        local_tag = elem.tag.rsplit("}", 1)[-1].lower()
        if local_tag in ("script", "foreignobject"):
            errors.append(f"{rel}: prohibited SVG element <{local_tag}>")
        if local_tag == "style" and elem.text and EXT_URL_RE.search(elem.text):
            errors.append(f"{rel}: external URL prohibited inside SVG <style>")
        for key, value in elem.attrib.items():
            attr_local = key.rsplit("}", 1)[-1].lower()
            if attr_local.startswith("on"):
                errors.append(f"{rel}: prohibited SVG event handler attribute {attr_local!r}")
            if EXT_URL_RE.search(value):
                errors.append(f"{rel}: external or active URL prohibited in SVG attribute {key}={value!r}")
    if CSS_EXT_URL_RE.search(txt):
        errors.append(f"{rel}: external url() reference prohibited inside SVG")


def validate_sitemap(sitemap_path: Path, errors: list[str]) -> None:
    txt = sitemap_path.read_text(encoding="utf-8")
    try:
        elem_root = ET.fromstring(txt)
    except ET.ParseError as exc:
        errors.append(f"sitemap.xml: invalid XML: {exc}")
        return
    locs: list[str] = []
    for node in elem_root.iter():
        if node.tag.endswith("}loc") or node.tag == "loc":
            loc = (node.text or "").strip()
            if not loc.startswith("https://offutt.ca/"):
                errors.append(f"sitemap.xml: unexpected <loc> URL {loc!r}")
            locs.append(loc)
    if not locs:
        errors.append("sitemap.xml: contains no <loc> entries")
    if len(locs) != len(set(locs)):
        errors.append("sitemap.xml: duplicate <loc> entries detected")


def validate_security_txt(sec_txt: str, errors: list[str], now: datetime | None = None) -> None:
    if "Canonical: https://offutt.ca/.well-known/security.txt" not in sec_txt:
        errors.append(".well-known/security.txt missing Canonical URL")
    expires_match = re.search(r"^Expires:\s*(.+)$", sec_txt, re.MULTILINE)
    if not expires_match:
        errors.append(".well-known/security.txt missing Expires")
        return
    raw_expires = expires_match.group(1).strip()
    try:
        parsed = datetime.fromisoformat(raw_expires.replace("Z", "+00:00"))
    except ValueError:
        errors.append(f".well-known/security.txt invalid ISO-8601 Expires timestamp: {raw_expires!r}")
        return
    if parsed.tzinfo is None:
        errors.append(f".well-known/security.txt Expires timestamp must include timezone: {raw_expires!r}")
        return
    ref_now = now or datetime.now(timezone.utc)
    if parsed <= ref_now:
        errors.append(f".well-known/security.txt Expires timestamp has lapsed: {raw_expires!r}")


def validate_mta_sts(mta_txt: str, errors: list[str]) -> None:
    lines = [line.strip() for line in mta_txt.splitlines() if line.strip()]
    fields: dict[str, list[str]] = {}
    for line in lines:
        if ":" not in line:
            errors.append(f".well-known/mta-sts.txt malformed directive line: {line!r}")
            continue
        key, value = line.split(":", 1)
        fields.setdefault(key.strip(), []).append(value.strip())
    if fields.get("version") != ["STSv1"]:
        errors.append(".well-known/mta-sts.txt must specify 'version: STSv1'")
    modes = fields.get("mode", [])
    if len(modes) != 1 or modes[0] not in ("testing", "enforce", "none"):
        errors.append(f".well-known/mta-sts.txt invalid mode: {modes!r}")
    if not fields.get("mx"):
        errors.append(".well-known/mta-sts.txt must declare at least one mx directive")
    max_ages = fields.get("max_age", [])
    if len(max_ages) != 1 or not max_ages[0].isdigit() or int(max_ages[0]) <= 0:
        errors.append(f".well-known/mta-sts.txt invalid max_age: {max_ages!r}")


def validate_indexnow_key(key_path: Path, errors: list[str]) -> None:
    key = key_path.read_text(encoding="utf-8").strip()
    if not INDEXNOW_KEY_RE.fullmatch(key):
        errors.append(f"{key_path.name}: invalid IndexNow key format (expected 32 lowercase hex chars)")
    elif key_path.name != f"{key}.txt":
        errors.append(f"{key_path.name}: filename does not match IndexNow key value {key!r}")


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
            "style-src 'self'",
            "style-src-attr 'none'",
            "script-src-attr 'none'",
            "object-src 'none'",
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
        validate_security_txt(sec_path.read_text(encoding="utf-8"), errors)

    mta_path = ROOT / ".well-known/mta-sts.txt"
    if mta_path.is_file():
        validate_mta_sts(mta_path.read_text(encoding="utf-8"), errors)

    sitemap_path = ROOT / "sitemap.xml"
    if sitemap_path.is_file():
        validate_sitemap(sitemap_path, errors)

    indexnow_path = ROOT / INDEXNOW_KEY_FILE
    if indexnow_path.is_file():
        validate_indexnow_key(indexnow_path, errors)

    for html_file in sorted(ROOT.glob("*.html")):
        raw = html_file.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{html_file.name}: UTF-8 BOM is prohibited")
        txt = raw.decode("utf-8")
        validate_scripts(html_file.name, txt, errors)
        validate_html_attributes(html_file.name, txt, errors, root=ROOT)
        if html_file.name == "404.html" and "noindex" not in txt:
            errors.append("404.html: missing <meta name='robots' content='noindex'>")
        if re.search(r"https?://fonts\.(googleapis|gstatic)\.com|cdn\.jsdelivr\.net|unpkg\.com", txt, re.IGNORECASE):
            errors.append(f"{html_file.name}: external CDN/font reference forbidden")

    for css_file in sorted((ROOT / "assets").rglob("*.css")):
        validate_css(css_file, ROOT, errors)

    for svg_file in sorted((ROOT / "assets").rglob("*.svg")):
        validate_svg(svg_file, ROOT, errors)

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
