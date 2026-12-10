# Offutt.ca

Pure-static, strict-CSP site and documentation portal for **[offutt.ca](https://offutt.ca)** hosted on Cloudflare Pages (zero Workers, zero third-party scripts or trackers).

## Local Preview & Verification

```powershell
python scripts/verify-site.py
python -m http.server 8080
```

## GitHub Actions Deployment

[`deploy.yml`](.github/workflows/deploy.yml) deploys the allowlisted static bundle to Cloudflare Pages project `offutt` inside the protected `production` GitHub Environment.

Required `production` environment secrets:
- `CLOUDFLARE_ACCOUNT_ID`
- `CLOUDFLARE_API_TOKEN` — Cloudflare Account API Token scoped strictly to `Account -> Cloudflare Pages -> Edit` on your account.
