# Cum2 (`cum2.ir`)

A security-hardened ASP.NET Core 10 URL shortener featuring custom slugs, link expiration, passphrase gates, hashed API keys, privacy-first analytics, SEO (`robots.txt`, `sitemap.xml`, Open Graph, JSON-LD), and an audited admin panel — built with a zero-CDN, zero-inline-script UI.

![URLForge Home](screenshots/home.png)

## Screenshots

| My Links Dashboard | Link Analytics |
| --- | --- |
| ![Dashboard](screenshots/dashboard.png) | ![Analytics](screenshots/analytics.png) |

| API Keys & REST Reference | Email OTP Verification |
| --- | --- |
| ![API Keys](screenshots/api.png) | ![Email OTP](screenshots/otp.png) |

| Admin Overview & Audit Log |
| --- |
| ![Admin Panel](screenshots/admin.png) |

> Screenshots were captured from the redesigned UI with synthetic sample data (no live credentials or API keys).

## Key Features

- **URL Shortening** — CSPRNG Base62 short codes (`7–8` chars) or custom slugs (`3–32` chars, reserved route protection).
- **Link Controls** — Optional labels, expiration presets (`1h` to `1y`, enforced on every redirect), pause/resume toggles, and passphrase-gated redirects.
- **Privacy-First Analytics** — SQL-aggregated daily click chart (SVG, zero external JS), browser/OS/device and referrer breakdowns, `/24` (IPv4) & `/48` (IPv6) IP masking, HMAC-SHA256 unique-visitor deduplication, and formula-safe CSV export.
- **Hashed API Keys** — 256-bit random keys (`uf_<prefix>_<secret>`), stored exclusively as HMAC-SHA256 digests with optional expiry and one-time secret reveal.
- **REST API (`/api/v1`)** — Create, list, inspect analytics, and delete links via `X-API-Key` with sliding-window rate limits.
- **Admin Panel (`/admin`)** — System overview, searchable users and links management, safe delete/role updates, and recent security audit logs.
- **Email OTP Authentication** — Built-in SMTP (STARTTLS, zero third-party API required) for registration email verification, optional per-user 2FA sign-in, and password reset; 6-digit CSPRNG codes stored strictly as `HMAC-SHA256` digests with `60s` resend cooldown, `5/hr` cap, `5` max verify attempts, and `AES-256-GCM` encrypted pending challenge cookies.
- **Technical SEO** — Canonical URLs, Open Graph (`og-image.png`), Twitter Card, Schema.org `WebApplication` JSON-LD, `site.webmanifest`, `apple-touch-icon.png`, dynamic `/robots.txt` and `/sitemap.xml`, plus `X-Robots-Tag: noindex, nofollow` on private/auth/redirect routes.
- **Secrets Management** — No real database credentials, SMTP passwords, or master keys are committed to this repository. Copy [appsettings.Production.example.json](appsettings.Production.example.json) to `appsettings.Production.json` (gitignored) on your deployment server or pass environment variables.

## Security & Cryptography Highlights

See [SECURITY.md](SECURITY.md) for the full threat model and key-management details.

- **PBKDF2-HMAC-SHA512** password hashing (310,000 iterations, 128-bit CSPRNG salt, constant-time compare, auto-rehash on login, dummy hash verification to reduce timing side-channels).
- **HKDF-SHA256** key ring deriving domain-separated keys from `Security:EncryptionKeyBase64` for:
  - **AES-256-GCM** field encryption (96-bit random nonce, 128-bit tag, AAD purpose binding; opt-in encrypted visitor IP retention via `Security:StoreEncryptedIp`).
  - **HMAC-SHA256** API key digests and visitor deduplication hashes.
- **Strict Redirect Safety** — Allowlists `http://` and `https://` only on both creation and redirect; blocks `javascript:`, `data:`, `vbscript:`, `file:`, embedded credentials (`https://trusted@evil.example`), and optional private/loopback targets (`Security:BlockPrivateNetworkTargets`).
- **CSRF, Session & Abuse Protection** — Global `AutoValidateAntiforgeryTokenAttribute`, server-verified cookie `SecurityStamp` (instant revocation on logout-all, password change, demotion, or deletion), per-account lockout, and built-in ASP.NET Core `RateLimiter`.
- **Hardened HTTP Headers** — Strict CSP Level 3, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `X-XSS-Protection: 0`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, HSTS, `Cache-Control: no-store` on sensitive routes, and Kestrel `Server` header removal.
- **Atomic First-Admin Bootstrap** — Serializable transaction guarded by a unique `AppSettings.Key` row prevents concurrent first-admin race conditions.

## Requirements

- [.NET 10.0 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- SQL Server (2019+, LocalDB, or SQL Server Express)

## Quick Start

1. **Clone the repository**
   ```bash
   git clone https://github.com/amirmmd92/URLForge.git
   cd URLForge
   ```

2. **Configure your database connection** in `appsettings.json` (or via environment variable `ConnectionStrings__DefaultConnection`):
   ```json
   {
     "ConnectionStrings": {
       "DefaultConnection": "Server=(localdb)\\mssqllocaldb;Database=URLForge;Trusted_Connection=True;MultipleActiveResultSets=true;Encrypt=True;TrustServerCertificate=True"
     }
   }
   ```
   > **Upgrading from an earlier version:** The schema was overhauled (hashed API keys, normalized unique user columns, security stamps, privacy-masked analytics, and audit logs). Drop the old database or create a fresh database before running, or generate a new EF Core migration.

3. **Run the application**
   ```bash
   dotnet run
   ```
   The database schema is created automatically on first startup via `EnsureCreated()` (for production deployments, prefer EF Core migrations).

4. **Create the first admin account**
   Navigate to `/Account/Register`. When `Security:AllowFirstUserAutoAdmin` is `true` on an empty database, the first registered user is atomically granted administrator privileges. After initial setup, set `Security__AllowFirstUserAutoAdmin=false` in production.

5. **Run the test suite**
   ```bash
   dotnet test URLForge.sln
   ```

## Production Configuration

Outside `Development`, URLForge requires a 256-bit Base64 master key and fails fast at startup if it is missing or invalid:

```bash
# Generate a 32-byte key
openssl rand -base64 32

# Example environment variables
export ASPNETCORE_ENVIRONMENT=Production
export Security__EncryptionKeyBase64="<generated-base64-key>"
export ConnectionStrings__DefaultConnection="<sql-server-connection-string>"
export BaseUrl="https://go.example.com"
export AllowedHosts="go.example.com"
export Security__AllowFirstUserAutoAdmin=false
```

| Setting | Default | Description |
| --- | --- | --- |
| `BaseUrl` | `https://cum2.ir` | Canonical HTTPS authority used for generated short URLs, canonical tags, `robots.txt`, and `sitemap.xml`. |
| `Security:EncryptionKeyBase64` | `""` | Required in non-Dev. 32-byte Base64 master key fed into HKDF-SHA256. |
| `Security:StoreEncryptedIp` | `false` | When `true`, also stores AES-256-GCM encrypted full visitor IPs alongside masked IPs. |
| `Security:PasswordHashIterations` | `310000` | PBKDF2-HMAC-SHA512 iteration count (`100000`–`2000000`). |
| `Security:MaxFailedLoginAttempts` | `5` | Failed sign-ins before temporary lockout. |
| `Security:LockoutMinutes` | `15` | Lockout duration in minutes. |
| `Security:SessionTimeoutHours` | `168` | Persistent "Keep me signed in" cookie lifetime. |
| `Security:MaxApiKeysPerUser` | `10` | Maximum concurrent active API keys per user. |
| `Security:AllowFirstUserAutoAdmin` | `true` | Allows the very first registered user on an empty DB to become admin. |
| `Security:BlockPrivateNetworkTargets` | `false` | Rejects `localhost` and RFC1918/link-local target URLs. |
| `Security:TrustForwardedHeaders` | `false` | Enable only behind a trusted reverse proxy. |

## REST API (`/api/v1`)

All endpoints except anonymous `POST /api/v1/shorten` require the `X-API-Key` header.

### Create a short link
```bash
curl -X POST "https://localhost:7078/api/v1/shorten" \
  -H "X-API-Key: uf_prefix_secret" \
  -H "Content-Type: application/json" \
  -d '{
    "url": "https://github.com/amirmmd92/URLForge",
    "customCode": "urlforge",
    "title": "URLForge Repo",
    "expiresInDays": 30,
    "password": "optional-passphrase"
  }'
```

### List your links
```bash
curl -H "X-API-Key: uf_prefix_secret" "https://localhost:7078/api/v1/links"
```

### Get link analytics
```bash
curl -H "X-API-Key: uf_prefix_secret" "https://localhost:7078/api/v1/links/1/analytics?days=14"
```

### Delete a link
```bash
curl -X DELETE -H "X-API-Key: uf_prefix_secret" "https://localhost:7078/api/v1/links/1"
```

Short links redirect via `GET /r/{shortCode}` (and `POST /r/{shortCode}/unlock` for passphrase-protected links).

## Project Structure

```text
├── URLForge.sln
├── URLForge.csproj
├── Program.cs                  # Hardened middleware, auth, antiforgery, rate limits
├── SECURITY.md                 # Threat model, crypto primitives, deployment guide
├── Security/
│   ├── KeyRing.cs              # HKDF-SHA256 domain key derivation
│   ├── PasswordHasher.cs       # PBKDF2-HMAC-SHA512 & NIST-aligned policy
│   ├── TokenCrypto.cs          # CSPRNG slugs/API keys, HMAC, IP masking
│   ├── FieldEncryptionService.cs # AES-256-GCM authenticated encryption
│   ├── UrlSafetyValidator.cs   # URL/slug validation, CSV neutralization, UA parser
│   ├── SecurityHeadersMiddleware.cs
│   └── SecurityOptions.cs
├── Data/ApplicationDbContext.cs
├── Models/                     # Entities & ViewModels
├── Services/                   # User, UrlShortener, Analytics, ApiKey, AuditLog
├── Controllers/                # Home, Account, Redirect, Api (/api/v1), Admin
├── Views/                      # Zero-inline-script Razor views
├── wwwroot/                    # Bespoke CSS design system, app.js, favicon.svg
├── screenshots/                # Current UI screenshots
└── tests/URLForge.Tests/       # xUnit security & validation test suite
```

## License

This project is provided for educational and development purposes.
