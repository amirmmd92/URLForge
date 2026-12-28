# Security Policy & Architecture

## Overview

URLForge is designed with defense-in-depth defaults suitable for modern self-hosted URL shortening.

## Cryptographic Primitives

| Asset / Operation | Primitive | Details |
| --- | --- | --- |
| User & link passwords | **PBKDF2-HMAC-SHA512** | 310,000 iterations (configurable >= 100,000), 128-bit CSPRNG salt, 256-bit derived key, constant-time compare (`CryptographicOperations.FixedTimeEquals`), automatic rehash on login when parameters upgrade. |
| Timing-attack mitigation | Dummy PBKDF2 verify | Unknown accounts and locked accounts execute a dummy PBKDF2 verification to equalize latency. |
| Short link slugs | CSPRNG Base62 | `RandomNumberGenerator.GetString` (7–8 chars by default, never `System.Random`). |
| API keys | **HMAC-SHA256** | 256-bit CSPRNG secret (`uf_<8-char-prefix>_<secret>`). Only the non-secret prefix and HMAC-SHA256 digest are stored; plaintext keys are shown **once** at creation and never persisted. |
| Field encryption at rest | **AES-256-GCM** | Random 96-bit nonce, 128-bit authentication tag, versioned envelope (`v1.<nonce>.<tag>.<ciphertext>`), and AAD purpose binding (`click-ip:{linkId}`). Optional encrypted visitor IP retention (`Security:StoreEncryptedIp`). |
| Key derivation | **HKDF-SHA256** | Single 256-bit master key (`Security:EncryptionKeyBase64`) derives distinct domain-separated sub-keys for field encryption, API key HMAC, and visitor pseudonymization. |
| Visitor IP privacy | `/24` / `/48` masking + HMAC | Default analytics mode masks IPv4 to `/24` and IPv6 to `/48`, while computing unique visitors via keyed HMAC-SHA256 (`VisitorHash`). |

## Application & HTTP Defenses

- **Strict URL allowlist**: Destination URLs are validated on both creation and redirect (`http://` and `https://` only). Embedded credentials (`https://trusted@evil.example`), control characters, and schemes such as `javascript:`, `data:`, `vbscript:`, and `file:` are rejected. Optional private/loopback network target blocking is available via `Security:BlockPrivateNetworkTargets`.
- **Custom slug validation**: 3–32 characters, alphanumeric + inner hyphens/underscores, with reserved route blocklisting (`admin`, `api`, `account`, `r`, etc.).
- **Host header safety**: Short URLs prefer the configured validated `BaseUrl` and `AllowedHosts` is restricted to `localhost;127.0.0.1` by default.
- **CSRF protection**: Global `AutoValidateAntiforgeryTokenAttribute` covers all MVC state-changing actions using strict `SameSite=Strict`, `HttpOnly` cookies and `RequestVerificationToken` headers. The `/api/v1` REST API authenticates strictly via `X-API-Key` headers (never cookies).
- **Session revocation**: Authentication cookies (`__Host-URLForge.Auth` in production, `HttpOnly`, `Secure`, `SameSite=Lax`) carry a server-verified CSPRNG `SecurityStamp`. Password changes, admin role changes, and account deletions take effect immediately on the next request.
- **Brute-force & abuse protection**:
  - Account lockout (default 5 failed attempts → 15-minute lockout).
  - ASP.NET Core `RateLimiter` policies on authentication (`12/min`), link shortening (`30/min`), `/api/v1` (`60/min`), and redirects (`240/min`).
- **Browser security headers**:
  - Strict Content Security Policy (`default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; object-src 'none'`), zero third-party CDNs, zero inline scripts, zero inline event handlers.
  - `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `X-XSS-Protection: 0`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `COOP`, `CORP`, HSTS, and `Cache-Control: no-store` on sensitive routes.
  - Kestrel `Server` header disabled.
- **Atomic first-admin bootstrap**: Registration executes inside a `Serializable` transaction guarded by a unique `AppSettings.Key` row to eliminate concurrent first-admin race conditions.
- **Safe exports & logging**: Analytics CSV exports neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`). Security audit logs strip control characters to prevent log forging.

## Production Deployment Checklist

1. Generate and inject a 256-bit master key via environment variable (never commit it):
   ```bash
   openssl rand -base64 32
   # Set Security__EncryptionKeyBase64=<output>
   ```
   Outside `Development`, URLForge refuses to start if `Security:EncryptionKeyBase64` is missing or not exactly 32 bytes.
2. Configure `AllowedHosts` and `BaseUrl` to your real HTTPS domain (e.g., `https://go.example.com`).
3. Supply `ConnectionStrings__DefaultConnection` via environment variable or secret manager.
4. Set `Security__AllowFirstUserAutoAdmin=false` after provisioning your administrator account.
5. Enable `Security__TrustForwardedHeaders=true` only when running behind a properly configured reverse proxy (and restrict `KnownProxies`/`KnownNetworks` as appropriate).
6. Terminate TLS 1.2/1.3 at your reverse proxy or edge load balancer.

## Reporting a Vulnerability

Please report suspected security issues privately by opening a GitHub Security Advisory on the repository rather than posting exploit details in public issues.
