# FourQuant certificates

Public TLS certificates for FourQuant services, kept renewed by a scheduled GitHub Actions job
(`.github/workflows/renew.yml`, twice a day).

- **No private keys here.** Each certificate is issued for `<name>/request.csr`, made by the server that uses the
  certificate; its private key never leaves that server. Certificates are public anyway (Certificate Transparency logs).
- The server downloads `<name>/fullchain.pem` and only uses it if it matches its own key, its name and its dates and
  chains to a trusted root.
- Let's Encrypt checks each name with a temporary DNS record set through Cloudflare. The Cloudflare token (repository
  secret `CLOUDFLARE_DNS_TOKEN`) may only edit DNS records of the zones in `sites.json`.
- A certificate is renewed when it ends within `renewDays` days, or when its request has a new key.
- `<name>/status.json` shows the current certificate and the week it was last checked.

To add a name: put its `request.csr` in a new folder, add it to `sites.json`, and run the workflow.
To test without publishing anything: run the workflow by hand with "staging" ticked.
