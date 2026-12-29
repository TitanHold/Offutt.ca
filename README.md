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

## License

MIT License — see [LICENSE](LICENSE).
