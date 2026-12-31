# Offutt.ca

> [!WARNING]
> **Status: Alpha — Active Development, Not Ready for Public Use.** `Offutt.ca` is in an early Alpha stage and under active development; APIs, interfaces, and formats may change without notice and it is not yet ready for production or public use. Beta builds are planned for Q1 2027.

Pure-static, strict-CSP site and documentation portal for **[offutt.ca](https://offutt.ca)** hosted on Cloudflare Pages (zero Workers, cookieless Cloudflare Web Analytics only — no cookies or cross-site trackers).

## Local Preview & Verification

```powershell
python scripts/verify-site.py
python -m unittest discover -s scripts -p "test_*.py" -v
python scripts/submit_indexnow.py --host offutt.ca --key-file cfb97ad5cd02e4b3b622e87e62dbaeec.txt --sitemap sitemap.xml --dry-run
python -m http.server 8080
```

## GitHub Actions Deployment

[`deploy.yml`](.github/workflows/deploy.yml) deploys the allowlisted static bundle to Cloudflare Pages project `offutt` inside the protected `production` GitHub Environment.

Required `production` environment secrets:
- `CLOUDFLARE_ACCOUNT_ID`
- `CLOUDFLARE_API_TOKEN` — Cloudflare Account API Token scoped strictly to `Account -> Cloudflare Pages -> Edit` on your account.

## Pure-Static Web & Python Verifier Best Practices

- **100% Pure-Static Cloudflare Pages (Zero Compute):** `offutt.ca` MUST remain pure static with zero `_worker.js`, zero `wrangler.*` (`wrangler.toml`, `wrangler.jsonc`, `wrangler.json`), and zero Pages Functions (`functions/`). `scripts/verify-site.py` fails immediately if any forbidden Workers/Functions path exists.
- **Explicit Deploy Allowlist Staging:** `.github/workflows/deploy.yml` stages only explicit allowlisted static pages, `assets/`, `_headers`, and discovery files (`robots.txt`, `sitemap.xml`, `llms.txt`, `llms-full.txt`, IndexNow key, `.well-known/security.txt`, `.well-known/mta-sts.txt`) to Cloudflare Pages.
- **Strict Self-Only CSP & Target Attribute Locks (`_headers`):** `_headers` enforces `default-src 'none'`, `style-src 'self'`, `script-src 'self' https://static.cloudflareinsights.com`, `img-src 'self'`, `font-src 'self'`, `frame-ancestors 'none'`, `COOP: same-origin`, `COEP: require-corp`, `CORP: same-origin`, HSTS preload, and `X-Robots-Tag: noindex, nofollow` on `*.pages.dev`. HTML pages permit only non-executable `application/ld+json` `<script>` blocks (zero executable inline scripts, zero `style=` or `on*=` attributes, zero CSS `@import` or external `url()`, safe SVG XML only). Target `_headers` hardening adds explicit `style-src-attr 'none'`, `script-src-attr 'none'`, and `object-src 'none'` directives.
- **HTML, CSS & Python Verification Standards:** Run `py scripts/verify-site.py` (or `python3 scripts/verify-site.py`) and `py -m unittest discover -s scripts -p "test_*.py" -v` before committing, maintaining BOM-free UTF-8 with Unix LF (`\n`). Target CI quality gates add The Nu Html Checker (`vnu`) or `HTMLHint` for HTML5/ARIA validation, **Stylelint** (`stylelint-config-standard`) for `assets/css/*.css`, **`ruff`** (`ruff check` + `ruff format --check`) for `scripts/*.py`, and **`zizmor`** static workflow auditing across `.github/workflows/*.yml` (with full-SHA pinned actions).

## License

MIT License — see [LICENSE](LICENSE).
