# Plex OIDC Bridge

A lightweight OIDC (OpenID Connect) Provider that uses Plex for authentication. Designed to bridge Plex users into identity flows like **Cloudflare Access**, **Pangolin**, **Tailscale**, or any other OIDC-compatible client.

> [!IMPORTANT]
> **New in this version — `CLIENT_IP_HEADER` (action may be required).** When `TRUST_PROXY_HEADERS=true`, the per-IP rate limiter now reads the client IP from a configurable header instead of a Cloudflare-specific one. It defaults to the rightmost `X-Forwarded-For` entry, which suits most reverse proxies (nginx, Traefik, Pangolin). **If you front this with Cloudflare, set `CLIENT_IP_HEADER=CF-Connecting-IP`.** Pointing it at a header your proxy does not overwrite lets clients spoof their IP and bypass rate limiting — see [Configuration Parameters](#configuration-parameters).

> [!WARNING]
> **By default, any Plex account can log in.** The bridge proves who a user is, not that they use your server. To limit logins to people who can reach your Plex server, set `PLEX_SERVER_ID` — see [Restricting logins to your Plex server](#restricting-logins-to-your-plex-server).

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
| `SESSION_TTL_MINUTES` | Env (Optional) | `10` | TTL for Plex/OIDC session (PIN) state before it expires. |
| `AUTH_CODE_TTL_MINUTES` | Env (Optional) | `10` | TTL for issued authorization codes before they expire. |
| `OIDC_CLIENT_ID` | Env (Optional) | Generated | If set, forces the specific Client ID. If not set, one is generated and saved to `/app/config/clients.json`. |
| `OIDC_CLIENT_SECRET` | Env (Optional) | Generated | If set, forces the specific Client Secret. |
| `PUID` / `PGID` | Env (Optional) | `1000` / `1000` | User and group the bridge runs as inside the container. On start, the entrypoint gives this user ownership of `/app/config`, then drops root privileges. Set these to match the owner you want for the mounted config folder (e.g. your Synology user). |

### Restricting logins to your Plex server
Set `PLEX_SERVER_ID` to your server's machine identifier. To allow users of several servers, separate the IDs with commas:

```yaml
environment:
  - PLEX_SERVER_ID=a1b2c3d4e5f6g7h8i9j0abcdef1234567890abcd,0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e
```

After a user signs in to Plex, the bridge uses that user's own token to ask plex.tv which servers they can reach (`/api/v2/resources`). It issues a login only if one of those servers is in your list, whether the user owns it or it was shared with them. No admin token is needed. If you remove someone's share in Plex, their next login is refused. Sessions your identity platform already issued stay valid until they expire.

If plex.tv cannot be reached during this check, the login fails rather than letting the user through.

#### Finding your Plex server ID
The value you need is the server's **machine identifier**: a 40-character hex string such as `a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0`. Use any of these methods; they all return the same value.

**Option 1: the `/identity` page (easiest)**
1. From a device on the same network as your Plex server, open `http://<your-server-ip>:32400/identity` in a browser. On the server itself, use `http://localhost:32400/identity`.
2. You'll see a short XML response like this:
   ```xml
   <MediaContainer size="0" claimed="1" machineIdentifier="a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0" version="1.41.0.1234"/>
   ```
3. Copy the value of `machineIdentifier`.

From a terminal you can do the same in one line:
```bash
curl -s http://<your-server-ip>:32400/identity | grep -o 'machineIdentifier="[^"]*"'
```

**Option 2: Plex Web**
1. Sign in at [app.plex.tv](https://app.plex.tv) as the server owner.
2. Open **Settings** (the wrench icon), then pick your server under **Settings → [your server name] → General**.
3. The address bar now reads `.../settings/server/<machineIdentifier>/general`. Copy the long hex string between `/server/` and the next `/`.

You can also open any movie or show on the server. The address bar then contains `#!/server/<machineIdentifier>/details?...`.

**Option 3: the server's `Preferences.xml`**
The ID is stored as `ProcessedMachineIdentifier` in Plex Media Server's `Preferences.xml`:

| Install | Location |
| :--- | :--- |
| Docker (linuxserver / official image) | `<your config volume>/Library/Application Support/Plex Media Server/Preferences.xml` |
| Linux (native package) | `/var/lib/plexmediaserver/Library/Application Support/Plex Media Server/Preferences.xml` |
| Synology (DSM 7) | `/volume1/PlexMediaServer/AppData/Plex Media Server/Preferences.xml` |
| macOS | `~/Library/Preferences/com.plexapp.plexmediaserver.plist` (key `ProcessedMachineIdentifier`) |
| Windows | Registry: `HKEY_CURRENT_USER\Software\Plex, Inc.\Plex Media Server`, value `ProcessedMachineIdentifier` |

For the file-based installs:
```bash
grep -o 'ProcessedMachineIdentifier="[^"]*"' "/path/to/Preferences.xml"
```

**Several servers**
Collect the ID of each server whose users should be allowed in, then join them with commas, without spaces: `PLEX_SERVER_ID=<id-1>,<id-2>`. Someone who has access to any one of these servers can log in.

**Check that it took effect**
On startup the bridge logs `PLEX_SERVER_ID set: only users with access to N configured Plex server(s) may log in`. If instead you see the warning that **any** Plex account can log in, the variable is not reaching the container.

### Persistence
The bridge stores generated keys and configuration in `/app/config`. You should mount this volume to persist your RSA signing keys and Client credentials.
- `oidc.key`: The RSA private key for signing tokens.
- `clients.json`: Stores the generated Client ID and Secret.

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
