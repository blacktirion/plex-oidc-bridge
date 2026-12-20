# Plex OIDC Bridge

A lightweight OIDC (OpenID Connect) Provider that uses Plex for authentication. Designed to bridge Plex users into identity flows like **Cloudflare Access**, **Pangolin**, **Tailscale**, or any other OIDC-compatible client.

> [!IMPORTANT]
> **New in this version**
>
> - **`PLEX_PRODUCT`: choose the name on Plex's sign-in screen.** Plex shows "*PlexOIDCBridge* would like to sign in to your Plex account" unless you set `PLEX_PRODUCT`, for example `PLEX_PRODUCT=My Plex Server`. Each install also now generates its own Plex client ID (saved as `config/plex_client_id`), so users will see the bridge as a new device in their Plex account the first time they sign in after updating. See [Customizing the Plex sign-in screen](#customizing-the-plex-sign-in-screen).
> - **`PLEX_SERVER_ID`: limit logins to users of your Plex server (recommended).** By default, any Plex account can log in: the bridge proves who a user is, not that they use your server. Set `PLEX_SERVER_ID` to your server's machine identifier, or a comma-separated list of several, and only users who own or have shared access to one of those servers can log in. Everyone else gets `403`. Leaving it unset keeps the old behaviour, so existing setups keep working after an update. See [Restricting logins to your Plex server](#restricting-logins-to-your-plex-server) and [Finding your Plex server ID](docs/finding-plex-server-id.md).
> - **`CLIENT_IP_HEADER` (action may be required).** When `TRUST_PROXY_HEADERS=true`, the per-IP rate limiter now reads the client IP from a configurable header instead of a Cloudflare-specific one. It defaults to the rightmost `X-Forwarded-For` entry, which suits most reverse proxies (nginx, Traefik, Pangolin). **If you front this with Cloudflare, set `CLIENT_IP_HEADER=CF-Connecting-IP`.** Pointing it at a header your proxy does not overwrite lets clients spoof their IP and bypass rate limiting. See [Configuration Parameters](#configuration-parameters).

## IMPORTANT DISCLAIMERS
1. This project is not affiliated with Plex, Inc. or Cloudflare, Inc. in any way. Use at your own risk. This software is provided "as is", without warranty of any kind.
2. This software is an **AUTHENTICATION** provider only. It does not provide authorization or user management features. You are responsible for configuring your identity platform to manage access control. This software is an easy way to capture Plex identities and use them in your existing OIDC flows. If you are unsure of the differences between authentication and authorization, please research those topics before using this software.
3. You should have a basic understanding of OIDC, OAuth2, and Plex authentication flows to use this software effectively.
4. Always run this software behind HTTPS (e.g., Cloudflare Tunnel, nginx reverse proxy with TLS, etc.) to protect user credentials and tokens. Anyone who can access this service and its signing keys can impersonate authenticated users; protect it accordingly.
5. Review the source code before use to ensure it meets your security requirements. Additionally, this software is for personal or homelab use only and should not be used in production or enterprise environments. It may lack the security features and compliance required for such use cases.
6. Plex may, at any time and without notice, change their authentication mechanisms or APIs, which could break this software. Attempts to update the software will be made on a best effort basis, but no guarantees are made.


## Features

- **Plex Authentication**: Users sign in via the standard Plex OAuth PIN flow.
- **OIDC Discovery**: Fully compliant `/.well-known/openid-configuration`.
- **JWKS Endpoint**: Automatically manages RSA signing keys for JWT verification.
- **Cloudflare Compatible**: Specifically tested with Cloudflare Access for homelab and media server security
- **Stable Identity**: Uses Plex `uuid` as the `sub` (subject) claim for stability, with email fallback.
- **Test Mode**: Optional built-in verification flow (`/test`) to verify the login process.

## Quick Start

### 1. Build & Run locally
```bash
# Build the binary
go build -o plex-bridge .

# Set your external URL (important for OIDC redirects)
export PUBLIC_URL="http://localhost:8080"
export ENABLE_TEST_ENDPOINTS="true"
export ALLOWED_REDIRECT_URIS="http://localhost:8080/test/callback"
export TRUST_PROXY_HEADERS="true"

# Start the bridge
./plex-bridge
```

### 2. Verify with Test Mode
Open your browser to `http://localhost:8080/test`. 
This will walk you through a complete Plex login and display the resulting OIDC claims (Email, Username, UUID, etc.).

## Docker Deployment

The recommended way to run this in a homelab is using Docker or Docker Compose.

### Running with Docker CLI
```bash
docker build -t plex-oidc-bridge .

docker run -d \
  -p 8080:8080 \
  -e PUBLIC_URL="https://auth.example.com" \
  -e ALLOWED_REDIRECT_URIS="https://example.com/callback,https://another.com/redirect" \
  -e TRUST_PROXY_HEADERS="true" \
  -e PLEX_SERVER_ID="your-server-machine-identifier" \
  -e PLEX_PRODUCT="My Plex" \
  -v ./config:/app/config \
  --name plex-bridge \
  plex-oidc-bridge
```

### Running with Docker Compose
```yaml
services:
  plex-bridge:
    image: ghcr.io/blacktirion/plex-oidc-bridge:latest
    container_name: plex-auth-bridge
    ports:
      - "8080:8080"
    volumes:
      - ./config:/app/config
    environment:
      - PUBLIC_URL=https://auth.example.com
      - PORT=8080
      - ALLOWED_REDIRECT_URIS=https://example.com/callback,https://another.com/redirect
      - TRUST_PROXY_HEADERS=true
      - PLEX_SERVER_ID=your-server-machine-identifier
      - PLEX_PRODUCT=My Plex
    restart: unless-stopped
```

## First Run & Setup

On the first run, the bridge will generate an OIDC Client ID and Secret if you don't provide them. 
**Secrets are never printed to logs for security reasons.** Retrieve your credentials from the configuration file:

```bash
# View the generated Client ID and Secret
cat config/clients.json
```

You will see output like this, which you can copy/paste into Cloudflare Access or your identity platform of choice:

```json
{
  "client_id": "AbCdEfGhIjKlMnOpQrStUvWx",
  "client_secret": "aBcDeFgHiJkLmNoPqRsTuVwXyZ123456"
}
```

Your OIDC endpoints are:
- **Auth URL**: `https://auth.example.com/authorize`
- **Token URL**: `https://auth.example.com/token`
- **JWKS URL (Certs)**: `https://auth.example.com/.well-known/jwks.json`
- **Discovery URL**: `https://auth.example.com/.well-known/openid-configuration`

## Configuration Parameters

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `PUBLIC_URL` | Env (Required) | - | The public HTTPS URL where this bridge is accessible (e.g., `https://auth.example.com`). The server will not start if this is unset. Used for discovery endpoints and OIDC redirects. |
| `PORT` | Env (Optional) | `8080` | The internal port the bridge listens on. |
| `ENABLE_TEST_ENDPOINTS` | Env (Optional) | `false` | Set to `"true"` to enable the `/test` debugging endpoints. |
| `ALLOWED_REDIRECT_URIS` | Env (Required) | *(none)* | Comma-separated whitelist of allowed `redirect_uri` values (must be `https`). If not set, authorization requests are rejected. |
| `TRUST_PROXY_HEADERS` | Env (Optional) | `false` | Set to `"true"` only if running behind a trusted reverse proxy (Cloudflare Tunnel, nginx, Traefik, Pangolin, etc.). When enabled, rate limiting derives the client IP from the `CLIENT_IP_HEADER` instead of the direct connection IP. Only enable this behind a proxy that overwrites that header, or clients can spoof their IP. |
| `CLIENT_IP_HEADER` | Env (Optional) | `X-Forwarded-For` | Header the trusted proxy sets to the real client IP (only used when `TRUST_PROXY_HEADERS=true`). Pick the one **your** proxy controls and overwrites on every request: `CF-Connecting-IP` for Cloudflare, `X-Real-IP` or the default `X-Forwarded-For` for nginx/Traefik/Pangolin. For `X-Forwarded-For` the **rightmost** entry (nearest hop) is used; other headers are taken as-is. If you name a header your proxy does not set, a client can forge it and evade the rate limiter. |
| `PLEX_SERVER_ID` | Env (Optional, recommended) | *(none)* | Comma-separated list of Plex server machine identifiers. When set, a user may only log in if they own **or** have been shared access to at least one of these servers; everyone else gets `403`. When unset, any Plex account can log in. See [Restricting logins to your Plex server](#restricting-logins-to-your-plex-server). |
| `PLEX_PRODUCT` | Env (Optional) | `PlexOIDCBridge` | App name shown on Plex's sign-in screen ("*name* would like to sign in to your Plex account") and as the device name in users' Plex accounts. Up to 64 characters; a value with line breaks or other control characters is ignored with a warning. See [Customizing the Plex sign-in screen](#customizing-the-plex-sign-in-screen). |
| `SESSION_TTL_MINUTES` | Env (Optional) | `10` | TTL for Plex/OIDC session (PIN) state before it expires. |
| `AUTH_CODE_TTL_MINUTES` | Env (Optional) | `10` | TTL for issued authorization codes before they expire. |
| `OIDC_CLIENT_ID` | Env (Optional) | Generated | If set, forces the specific Client ID. If not set, one is generated and saved to `/app/config/clients.json`. |
| `OIDC_CLIENT_SECRET` | Env (Optional) | Generated | If set, forces the specific Client Secret. |
| `PUID` / `PGID` | Env (Optional) | `1000` / `1000` | User and group the bridge runs as inside the container. On start, the entrypoint gives this user ownership of `/app/config`, then drops root privileges. Set these to match the owner you want for the mounted config folder (e.g. your Synology user). |

### Restricting logins to your Plex server
Set `PLEX_SERVER_ID` to your server's machine identifier. To allow users of several servers, separate the IDs with commas:

```yaml
environment:
  - PLEX_SERVER_ID=a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0,0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e
```

After a user signs in to Plex, the bridge uses that user's own token to ask plex.tv which servers they can reach (`/api/v2/resources`). It issues a login only if one of those servers is in your list, whether the user owns it or it was shared with them. No admin token is needed. If you remove someone's share in Plex, their next login is refused. Sessions your identity platform already issued stay valid until they expire.

If plex.tv cannot be reached during this check, the login fails rather than letting the user through.

> [!NOTE]
> **Known limitation:** a server ID is an identifier, not a secret. It appears in Plex Web URLs and on the server's `/identity` page. The bridge trusts plex.tv's list of servers a user can reach, and it cannot tell your real server from one that presents the same ID. It is unconfirmed whether plex.tv would let another account register a server with your ID. Treat `PLEX_SERVER_ID` as a strong filter against random Plex accounts, not as cryptographic proof of server membership. For sensitive apps, keep an allowlist of users or groups in your identity platform as well.

**Finding your server ID:** open `http://<your-server-ip>:32400/identity` and copy the `machineIdentifier` value. For other methods (Plex Web, `Preferences.xml`) and for checking that the setting took effect, see [Finding your Plex server ID](docs/finding-plex-server-id.md).

### Customizing the Plex sign-in screen
When users sign in, Plex can show a consent screen that reads "**PlexOIDCBridge** would like to sign in to your Plex account". Users who don't know what an OIDC bridge is may find that confusing. Set `PLEX_PRODUCT` to a name they'll recognise, such as your server's name:

```yaml
environment:
  - PLEX_PRODUCT=My Plex Server
```

The name also appears as the device name under **Authorized Devices** in each user's Plex account. The startup log confirms the name in use (`Plex app name : ...`).

Only the app name can be changed. Plex's own text on that screen, including its red warning, is set by Plex.

> [!NOTE]
> **Plex doesn't show the name on every screen.** Plex decides what its sign-in pages display. A user who isn't signed in to Plex yet, or whose account Plex remembers, may only see a **Security Alert** ("Another device is attempting to sign in…") with sign-in buttons and no app name. Depending on the flow, the "*name* would like to sign in" prompt may appear after they authenticate, or not at all. To confirm the name is set, open [plex.tv/devices](https://plex.tv/devices) after signing in through the bridge: it is listed under **Authorized Devices** with your `PLEX_PRODUCT` name.

### Persistence
The bridge stores generated keys and configuration in `/app/config`. You should mount this volume to persist your RSA signing keys and Client credentials.
- `oidc.key`: The RSA private key for signing tokens.
- `clients.json`: Stores the generated Client ID and Secret.
- `plex_client_id`: This install's Plex client identifier, generated on first start. Plex lists each client identifier as a separate device in a user's account. Keep the file so users don't see a new device after every redeploy.

### Container user
The bridge no longer runs as root. The container starts as root only long enough to `chown` `/app/config` to `PUID:PGID` (so config folders created by older versions keep working), then runs the bridge as that user. If you run the container with your own `user:` setting, the entrypoint skips the `chown`, so make sure that user can write to the config folder.

### How Parameters Work
- **`PUBLIC_URL`**: This tells the bridge how to construct its own URLs. If you are using a Cloudflare Tunnel or Reverse Proxy, set this to your public domain.

## Cloudflare Access Configuration

To use this bridge with Cloudflare Access/Zero Trust:

1.  **Identity Provider**: Add a new **Generic OIDC** provider.
2.  **Get Your Credentials**: Retrieve your Client ID and Secret from `config/clients.json` (never from logs).
3.  **Configuration**:
    *   **Name**: Plex
    *   **App ID**: `<Client ID from config/clients.json>`
    *   **App Secret**: `<Client Secret from config/clients.json>`
    *   **Auth URL**: `https://your-bridge-url.com/authorize`
    *   **Token URL**: `https://your-bridge-url.com/token`
    *   **Certificate URL**: `https://your-bridge-url.com/.well-known/jwks.json`
4.  **Scopes**: Ensure `openid`, `email`, and `profile` are requested.

## License

MIT
