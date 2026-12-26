#!/usr/bin/env python3
"""Unit tests for offutt.ca verification and IndexNow submission scripts (stdlib only)."""

from __future__ import annotations

from datetime import datetime, timezone
import http.client
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import urllib.error

SCRIPTS_DIR = Path(__file__).resolve().parent


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify_site = _load_module("verify_site", SCRIPTS_DIR / "verify-site.py")
submit_indexnow = _load_module("submit_indexnow", SCRIPTS_DIR / "submit_indexnow.py")


class SubmitIndexNowTests(unittest.TestCase):
    def test_retries_on_http_client_exception(self) -> None:
        calls = 0

        def fake_submit(_endpoint: str, _payload: dict[str, object], _timeout: float) -> tuple[int, str]:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise http.client.IncompleteRead(b"partial")
            if calls == 2:
                raise http.client.BadStatusLine("bad")
            return 200, "OK"

        with (
            mock.patch.object(submit_indexnow, "submit", side_effect=fake_submit),
            mock.patch.object(submit_indexnow.time, "sleep") as sleep_mock,
        ):
            status, body = submit_indexnow.submit_with_retries(
                "https://api.indexnow.org/indexnow",
                {"host": "offutt.ca"},
                timeout=5.0,
                retries=2,
                retry_delay=1.0,
            )

        self.assertEqual((status, body), (200, "OK"))
        self.assertEqual(calls, 3)
        self.assertEqual(sleep_mock.call_count, 2)

    def test_retries_on_transient_429_and_urlerror(self) -> None:
        responses = [
            (429, "rate limited"),
            urllib.error.URLError("temporary dns failure"),
            (202, "Accepted"),
        ]

        def fake_submit(_endpoint: str, _payload: dict[str, object], _timeout: float) -> tuple[int, str]:
            nxt = responses.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        with (
            mock.patch.object(submit_indexnow, "submit", side_effect=fake_submit),
            mock.patch.object(submit_indexnow.time, "sleep") as sleep_mock,
        ):
            status, body = submit_indexnow.submit_with_retries(
                "https://api.indexnow.org/indexnow",
                {"host": "offutt.ca"},
                timeout=5.0,
                retries=2,
                retry_delay=0.5,
            )

        self.assertEqual((status, body), (202, "Accepted"))
        self.assertEqual([c.args[0] for c in sleep_mock.call_args_list], [0.5, 1.0])

    def test_does_not_retry_non_retryable_4xx(self) -> None:
        with (
            mock.patch.object(submit_indexnow, "submit", return_value=(403, "Forbidden")) as submit_mock,
            mock.patch.object(submit_indexnow.time, "sleep") as sleep_mock,
        ):
            status, body = submit_indexnow.submit_with_retries(
                "https://api.indexnow.org/indexnow",
                {"host": "offutt.ca"},
                timeout=5.0,
                retries=3,
                retry_delay=1.0,
            )

        self.assertEqual((status, body), (403, "Forbidden"))
        self.assertEqual(submit_mock.call_count, 1)
        sleep_mock.assert_not_called()

    def test_load_key_and_sitemap_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = "a" * 32
            key_file = root / f"{key}.txt"
            key_file.write_text(key, encoding="utf-8")
            self.assertEqual(submit_indexnow.load_key(key_file), key)

            bad_name = root / "wrong.txt"
            bad_name.write_text(key, encoding="utf-8")
            with self.assertRaises(ValueError):
                submit_indexnow.load_key(bad_name)

            sitemap = root / "sitemap.xml"
            sitemap.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                "<url><loc>https://offutt.ca/</loc></url>"
                "<url><loc>https://offutt.ca/private</loc></url>"
                "</urlset>",
                encoding="utf-8",
            )
            urls = submit_indexnow.load_sitemap_urls(sitemap, "offutt.ca", ["/private"])
            self.assertEqual(urls, ["https://offutt.ca/"])

    def test_endpoint_validation_no_redirect_and_closes_http_error(self) -> None:
        import io

        for bad in (
            "http://api.indexnow.org/indexnow",
            "file:///etc/passwd",
            "https://evil.example/indexnow",
            "https://user:pass@api.indexnow.org/indexnow",
        ):
            with self.assertRaises(ValueError, msg=bad):
                submit_indexnow.validate_endpoint(bad)
        self.assertIsNone(
            submit_indexnow._NoRedirectHandler().redirect_request(None, None, 307, "Temp", {}, "https://evil.example/")
        )
        closed = {"flag": False}

        class TrackingHTTPError(urllib.error.HTTPError):
            def close(self) -> None:
                closed["flag"] = True
                super().close()

        err = TrackingHTTPError("https://api.indexnow.org/indexnow", 429, "Rate", hdrs=None, fp=io.BytesIO(b"slow"))
        fake_opener = mock.Mock()
        fake_opener.open.side_effect = err
        with mock.patch.object(submit_indexnow, "_build_opener", return_value=fake_opener):
            status, body = submit_indexnow.submit("https://api.indexnow.org/indexnow", {"host": "offutt.ca"}, 5.0)
        self.assertEqual((status, body), (429, "slow"))
        self.assertTrue(closed["flag"])


class VerifySiteTests(unittest.TestCase):
    def test_html_attributes_reject_inline_events_and_styles(self) -> None:
        errors: list[str] = []
        html = '<a href="/" onclick="alert(1)" style="color:red">Home</a><a href="javascript:alert(1)">Bad</a>'
        verify_site.validate_html_attributes("test.html", html, errors)
        self.assertTrue(any("inline style=" in e for e in errors), errors)
        self.assertTrue(any("inline event handler 'onclick'" in e for e in errors), errors)
        self.assertTrue(any("prohibited javascript: URI" in e for e in errors), errors)

    def test_html_attributes_allow_prose_containing_onclick(self) -> None:
        errors: list[str] = []
        html = "<p>Prose mentioning onclick= and style= outside attributes is fine.</p>"
        verify_site.validate_html_attributes("test.html", html, errors)
        self.assertEqual(errors, [])

    def test_validate_scripts_rejects_spaced_end_tag_unclosed_and_invalid_json_ld(self) -> None:
        errors_spaced: list[str] = []
        verify_site.validate_scripts(
            "spaced.html",
            "<html><body><script>alert(1)</script ></body></html>",
            errors_spaced,
        )
        self.assertTrue(
            any("executable or non-JSON-LD <script>" in e for e in errors_spaced),
            errors_spaced,
        )

        errors_unclosed: list[str] = []
        verify_site.validate_scripts(
            "unclosed.html",
            '<html><body><script type="application/ld+json">{"@context":"https://schema.org"}',
            errors_unclosed,
        )
        self.assertTrue(
            any("malformed or unclosed <script>" in e for e in errors_unclosed),
            errors_unclosed,
        )

        errors_truncated: list[str] = []
        verify_site.validate_scripts(
            "truncated.html",
            '<html><body><script type="application/ld+json"',
            errors_truncated,
        )
        self.assertTrue(
            any("malformed or unclosed <script>" in e for e in errors_truncated),
            errors_truncated,
        )

        errors_self_closing: list[str] = []
        verify_site.validate_scripts(
            "selfclose.html",
            '<html><body><script src="/evil.js" /></script></body></html>',
            errors_self_closing,
        )
        self.assertTrue(
            any("malformed self-closing <script>" in e for e in errors_self_closing),
            errors_self_closing,
        )
        self.assertTrue(
            any("malformed or unclosed <script>" in e for e in errors_self_closing),
            errors_self_closing,
        )

        errors_bad_json: list[str] = []
        verify_site.validate_scripts(
            "badjson.html",
            '<html><body><script type="application/ld+json">{"no_context":true}</script></body></html>',
            errors_bad_json,
        )
        self.assertTrue(
            any("JSON-LD block missing @context" in e for e in errors_bad_json),
            errors_bad_json,
        )

        errors_valid: list[str] = []
        verify_site.validate_scripts(
            "valid.html",
            '<html><body><script type="application/ld+json">{"@context":"https://schema.org","@type":"SoftwareApplication"}</script></body></html>',
            errors_valid,
        )
        self.assertEqual(errors_valid, [])

    def test_css_rejects_external_url_and_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            css = root / "assets" / "css" / "style.css"
            css.parent.mkdir(parents=True)
            css.write_text(
                '@import url("other.css");\nbody { background: url("https://example.com/a.png"); }\n',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_site.validate_css(css, root, errors)
            self.assertTrue(any("external or active url()" in e for e in errors), errors)
            self.assertTrue(any("@import" in e for e in errors), errors)

    def test_svg_rejects_script_and_event_handlers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            svg = root / "assets" / "img" / "bad.svg"
            svg.parent.mkdir(parents=True)
            svg.write_text(
                '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>x()</script></svg>',
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_site.validate_svg(svg, root, errors)
            self.assertTrue(any("<script>" in e for e in errors), errors)
            self.assertTrue(any("'onload'" in e for e in errors), errors)

    def test_mta_sts_validation(self) -> None:
        errors: list[str] = []
        verify_site.validate_mta_sts(
            "version: STSv1\nmode: testing\nmx: route1.mx.cloudflare.net\nmax_age: 86400\n",
            errors,
        )
        self.assertEqual(errors, [])

        bad_errors: list[str] = []
        verify_site.validate_mta_sts("version: STSv2\nmode: broken\nmax_age: 0\n", bad_errors)
        self.assertEqual(len(bad_errors), 4, bad_errors)

    def test_security_txt_expiration_validation(self) -> None:
        now = datetime(2026, 12, 20, 0, 0, tzinfo=timezone.utc)
        valid_txt = (
            "Canonical: https://offutt.ca/.well-known/security.txt\n"
            "Expires: 2027-12-10T00:00:00.000Z\n"
        )
        errors: list[str] = []
        verify_site.validate_security_txt(valid_txt, errors, now=now)
        self.assertEqual(errors, [])

        expired_txt = (
            "Canonical: https://offutt.ca/.well-known/security.txt\n"
            "Expires: 2025-01-01T00:00:00.000Z\n"
        )
        exp_errors: list[str] = []
        verify_site.validate_security_txt(expired_txt, exp_errors, now=now)
        self.assertTrue(any("lapsed" in e for e in exp_errors), exp_errors)

    def test_sitemap_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sitemap = Path(tmp) / "sitemap.xml"
            sitemap.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                "<url><loc>https://evil.example/</loc></url>"
                "<url><loc>https://offutt.ca/</loc></url>"
                "<url><loc>https://offutt.ca/</loc></url>"
                "</urlset>",
                encoding="utf-8",
            )
            errors: list[str] = []
            verify_site.validate_sitemap(sitemap, errors)
            self.assertTrue(any("unexpected <loc>" in e for e in errors), errors)
            self.assertTrue(any("duplicate <loc>" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
