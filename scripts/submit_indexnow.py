#!/usr/bin/env python3
"""Submit canonical sitemap URLs to IndexNow after a static site deploy (stdlib only)."""

from __future__ import annotations

import argparse
import http.client
import json
from pathlib import Path
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

KEY_RE = re.compile(r"^[a-f0-9]{32}$")
DEFAULT_ENDPOINT = "https://api.indexnow.org/indexnow"
ALLOWED_ENDPOINT_HOSTS = frozenset({
    "api.indexnow.org",
    "www.bing.com",
    "yandex.com",
    "search.seznam.cz",
})
USER_AGENT = "TitanHold-IndexNow-Submitter/1.0 (+https://titanhold.ca)"
RETRYABLE_STATUSES = {429, 500, 502, 503, 504}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def validate_endpoint(endpoint: str) -> str:
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme != "https":
        raise ValueError(f"IndexNow endpoint must use https:// scheme, got {endpoint!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"IndexNow endpoint must not include embedded credentials: {endpoint!r}")
    host = (parsed.hostname or "").lower()
    if not host or host not in ALLOWED_ENDPOINT_HOSTS:
        raise ValueError(
            f"IndexNow endpoint host {host!r} is not in allowlist {sorted(ALLOWED_ENDPOINT_HOSTS)}"
        )
    if parsed.port not in (None, 443):
        raise ValueError(f"IndexNow endpoint must use port 443, got {parsed.port!r}")
    return endpoint


def _build_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
        _NoRedirectHandler(),
    )


def load_key(key_file: Path) -> str:
    if not key_file.is_file():
        raise ValueError(f"Missing IndexNow key file: {key_file}")
    key = key_file.read_text(encoding="utf-8").strip()
    if not KEY_RE.fullmatch(key):
        raise ValueError(f"Invalid IndexNow key in {key_file} (expected 32 lowercase hex chars)")
    if key_file.name != f"{key}.txt":
        raise ValueError(f"Key file name {key_file.name!r} does not match key {key!r}")
    return key


def load_sitemap_urls(sitemap_path: Path, host: str, exclude_paths: list[str]) -> list[str]:
    if not sitemap_path.is_file():
        raise ValueError(f"Missing sitemap: {sitemap_path}")
    root = ET.parse(sitemap_path).getroot()
    prefix = f"https://{host}/"
    urls: list[str] = []
    seen: set[str] = set()
    for node in root.iter():
        if node.tag.endswith("}loc") or node.tag == "loc":
            loc = (node.text or "").strip()
            if not loc:
                continue
            if not loc.startswith(prefix):
                raise ValueError(f"Sitemap URL {loc!r} does not match expected prefix {prefix!r}")
            parsed_path = urllib.parse.urlsplit(loc).path
            if any(ex in parsed_path for ex in exclude_paths):
                continue
            if loc not in seen:
                seen.add(loc)
                urls.append(loc)
    if not urls:
        raise ValueError(f"No eligible URLs found in {sitemap_path}")
    return urls


def submit(endpoint: str, payload: dict[str, object], timeout: float) -> tuple[int, str]:
    validate_endpoint(endpoint)
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": USER_AGENT,
        },
    )
    opener = _build_opener()
    try:
        with opener.open(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", errors="replace").strip()
            return resp.status, text
    except urllib.error.HTTPError as exc:
        try:
            text = exc.read().decode("utf-8", errors="replace").strip()
        finally:
            exc.close()
        return exc.code, text


def submit_with_retries(
    endpoint: str,
    payload: dict[str, object],
    timeout: float,
    retries: int,
    retry_delay: float,
) -> tuple[int, str]:
    attempts = max(1, retries + 1)
    for attempt in range(1, attempts + 1):
        try:
            status, response_text = submit(endpoint, payload, timeout)
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            status, response_text = 0, str(exc)

        if status in (200, 202):
            return status, response_text

        retryable = status == 0 or status in RETRYABLE_STATUSES
        if not retryable or attempt >= attempts:
            return status, response_text

        delay = retry_delay * (2 ** (attempt - 1))
        print(
            f"IndexNow transient failure (attempt {attempt}/{attempts}, status={status}); retrying in {delay:.1f}s...",
            file=sys.stderr,
        )
        time.sleep(delay)

    return 0, "Exhausted retries"


def main() -> int:
    parser = argparse.ArgumentParser(description="Submit sitemap URLs to IndexNow.")
    parser.add_argument("--host", required=True, help="Canonical hostname (e.g. offutt.ca)")
    parser.add_argument("--key-file", required=True, type=Path, help="Path to <key>.txt")
    parser.add_argument("--sitemap", required=True, type=Path, help="Path to sitemap.xml")
    parser.add_argument(
        "--exclude-path",
        action="append",
        default=[],
        help="Skip URLs whose path contains this substring (repeatable)",
    )
    parser.add_argument("--wait", type=float, default=0.0, help="Seconds to wait before submitting")
    parser.add_argument("--timeout", type=float, default=20.0, help="HTTP timeout in seconds")
    parser.add_argument("--retries", type=int, default=2, help="Retries on HTTP 429/5xx or network error")
    parser.add_argument("--retry-delay", type=float, default=3.0, help="Initial retry backoff in seconds")
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT, help="IndexNow API endpoint")
    parser.add_argument("--dry-run", action="store_true", help="Validate and print payload without POSTing")
    args = parser.parse_args()

    validate_endpoint(args.endpoint)
    key = load_key(args.key_file)
    urls = load_sitemap_urls(args.sitemap, args.host, args.exclude_path)
    payload = {
        "host": args.host,
        "key": key,
        "keyLocation": f"https://{args.host}/{key}.txt",
        "urlList": urls,
    }

    if args.dry_run:
        print(json.dumps(payload, indent=2))
        return 0

    if args.wait > 0:
        time.sleep(args.wait)

    status, response_text = submit_with_retries(
        args.endpoint, payload, args.timeout, args.retries, args.retry_delay
    )
    snippet = response_text[:200] + ("..." if len(response_text) > 200 else "")
    print(f"IndexNow POST {args.host} ({len(urls)} URL(s)) -> HTTP {status}" + (f" ({snippet})" if snippet else ""))
    if status in (200, 202):
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
