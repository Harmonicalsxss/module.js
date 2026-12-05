# Recon Pack (Open WebUI tool)

Passive audit helpers for sites you are authorized to test:

| Function | What it does |
|---|---|
| `extract_forms` | Lists forms, fields, hidden tokens and inputs outside forms. Notes password forms over HTTP and POST forms with no token-like field. |
| `inspect_tls` | Certificate subject, issuer, dates, SANs, key size and signature hash, even when the certificate does not validate (and why). Probes TLS 1.0 to 1.3. |
| `check_headers` | Grades header values, cookie flags and prefixes (including cookies set during redirects), the HTTP to HTTPS redirect, basic CORS headers and version banners, with rough severities. |
| `crypto` | hash, hmac, base64/base64url/url/hex encode and decode, and `jwt_decode` with readable times and review notes. No signature verification. |

## Install

Open WebUI: Workspace > Tools > + > paste `recon_pack.py`. Then open the tool's
valves and set **`allowed_hosts`**. Until you do, the three network functions
refuse to run (`crypto` and `extract_forms(html=...)` work without it).

## Valves

| Valve | Default | Meaning |
|---|---|---|
| `allowed_hosts` | empty | Comma-separated scope. `example.com` also covers subdomains. IPs and CIDR ranges work. |
| `allow_private_ips` | off | Allow targets that resolve to private, loopback, link-local or other non-public addresses. Turn on only for internal audits. |
| `verify_tls` | on | Verify TLS for `extract_forms` and `check_headers`. |
| `ca_bundle` | empty | PEM file of extra CAs to trust, e.g. an internal CA. |
| `timeout_seconds` | 20 | Per-connection timeout. |
| `max_body_bytes` | 1000000 | Body cap for `extract_forms`. |
| `max_redirects` | 5 | Every hop is scope-checked. |
| `expiry_warning_days` | 30 | "Expiring soon" threshold. |
| `probe_tls_versions` | on | Four extra handshakes per `inspect_tls`. |
| `user_agent` | `ReconPack/1.1 (authorized security audit)` | Identifies the traffic to the site owner. |

## Safety design

- **Scope and SSRF.** Every host, including each redirect hop, must match
  `allowed_hosts`. By default it must also resolve only to public addresses, so a
  page cannot steer the model into `localhost` or cloud metadata endpoints.
- **Untrusted text.** Page and certificate text is fenced in
  `BEGIN/END TARGET DATA <random tag>` blocks and flattened to single, capped
  lines, so it cannot forge the fence or pose as tool output.
- **Passive only.** One GET per URL (plus redirects), TLS handshakes, and local
  crypto. Nothing is submitted, guessed or forged.

## Known limits

- For HTTP checks the host is resolved and checked, then `requests` resolves it
  again. A host in scope whose DNS changes in between (DNS rebinding) could
  still reach another address. `inspect_tls` connects to the checked address.
- `inspect_tls` describes the leaf certificate only. It does not check the
  chain or revocation.
- A TLS 1.0/1.1 result of "untestable here" means this machine's OpenSSL would
  not offer that version, not that the server refuses it.
- Severities are starting points for a report, not verdicts.

## Tests

```bash
pip install pytest requests cryptography pydantic
pytest recon-pack
```

They run against local HTTP and TLS servers with certificates generated on the
fly. Nothing leaves the machine.

## Changes from 1.0.0

- New scope/SSRF valves (`allowed_hosts`, `allow_private_ips`); redirects followed hop by hop.
- Fixed: cookie flags matched as substrings (`__Secure-x=insecure` counted as Secure).
- Fixed: forms without `</form>` were dropped; nested `<form>` replaced the outer one; `<button>` default type; `form="id"` fields.
- Fixed: pages without a charset header were decoded as ISO-8859-1.
- Fixed: cookies set on redirect responses were missed.
- Fixed: IPv6 hosts in `inspect_tls`; every SSL error was called "invalid/self-signed".
- Fixed: `base64_decode` silently dropped invalid characters; binary output lost to `replace`; MD5 failed on FIPS hosts; `jwt_decode` crashed on non-object headers.
- New: certificate details for invalid certs, key size, signature hash, TLS version probe, header value grading, severities, `async` with status updates.
