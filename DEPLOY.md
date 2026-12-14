# Deploying `data.firo.one` on a VPS

Turnkey production deployment guide for Debian / Ubuntu Linux VPS hosts (`amd64` or `arm64`). Because `firodata` is a single pure-Rust binary with embedded `redb` storage and built-in P2P sync, **no `firod`, PostgreSQL, or Node.js installation is required**.

**Architecture**

```text
                 (TLS, auto)          (HTTP, loopback)
Internet ──────► Caddy ─────────────► firodata ──┬─► Firo P2P network (:8168)
:443             :443                 :7777      ├─► ip-api.com (cached geo, or local .mmdb)
                                                 └─► /var/lib/firodata (redb + LZ4 blocks)
```

---

## Hardware Guidelines

| Deployment | Minimum | Recommended |
| --- | --- | --- |
| Full Mainnet Explorer + Network Map | 2 vCPU, 4 GB RAM, 80 GB NVMe/SSD | 4 vCPU, 8 GB RAM, 120 GB NVMe SSD |

---

## Quick Start (Automated)

### Install or upgrade in one line

Point your domain's DNS `A`/`AAAA` records at the VPS, then run:

```sh
f=$(mktemp) && curl -fsSL https://raw.githubusercontent.com/jzbz/data.firo.one/master/deploy.sh -o "$f" && sudo bash "$f" --domain data.firo.one; rm -f "$f"
```

One line handles both initial installs and upgrades:
- Downloads the full script before running it, so a dropped connection cannot execute a truncated script.
- Records your deployment choices in `/etc/default/firodata-deploy`, so re-runs inherit your domain, network, and options automatically.
- Installs a SHA-256 verified Rust toolchain under `/opt/rust` and Caddy from its official apt repository.
- Builds from a root-owned checkout (`/opt/firodata-src`) and only swaps `/usr/local/bin/firodata` into place after `cargo build --release` succeeds — a failed build never takes down the running service.
- Detects hand-customized `/etc/caddy/Caddyfile` and `/etc/default/firodata` files (when the `# Managed by data.firo.one deploy.sh` header is removed) and leaves them untouched on upgrade.

> `raw.githubusercontent.com` can cache `deploy.sh` for a few minutes after a push; the Rust source it builds is always fetched fresh from GitHub.

### Alternative: root-owned clone one-liner

If you prefer pulling `deploy.sh` directly over git rather than `raw.githubusercontent.com`:

```sh
sudo sh -c 'd=/root/data.firo.one; { [ -d "$d/.git" ] || git clone https://github.com/jzbz/data.firo.one "$d"; } && git -C "$d" pull --ff-only && "$d/deploy.sh" --domain data.firo.one'
```

### Useful flags

| Flag | Effect |
| --- | --- |
| `--domain <host>` | Domain to serve; Caddy provisions and renews a Let's Encrypt TLS certificate automatically. |
| `--http` | Serve plain HTTP on `:80` (no domain needed) — handy for quick testing. |
| `--testnet` | Index Firo testnet instead of mainnet. |
| `--repo <url>` | Git repository to deploy (default: `https://github.com/jzbz/data.firo.one`). |
| `--branch <name>` | Git branch to deploy (default: `master`). |
| `--listen <ip:port>` | Internal bind address (default: `127.0.0.1:7777`). |
| `--data-dir <path>` | Persistent state directory (default: `/var/lib/firodata`). |
| `--cache-mb <n>` | `redb` cache size in MiB (default: auto-sized from host RAM, `128..8192`). |
| `--extra-args "<args>"` | Extra flags passed to `firodata serve` (e.g. `--no-tor` or `--socks5 127.0.0.1:9050`). |

---

## Cloudflare (Optional DDoS Protection)

To sit `data.firo.one` behind Cloudflare:

1. Point your Cloudflare `A`/`AAAA` record at the VPS (**DNS-only** first so Caddy can issue its Let's Encrypt cert, then flip to **Proxied**, or use a Cloudflare Origin Certificate).
2. Set SSL/TLS mode to **Full (strict)**.
3. Remove the `# Managed by data.firo.one deploy.sh` first line from `/etc/caddy/Caddyfile` (so future upgrades preserve your edit) and forward `Cf-Connecting-Ip` as `X-Real-IP`:

```caddyfile
data.firo.one {
	encode zstd gzip
	reverse_proxy 127.0.0.1:7777 {
		header_up -True-Client-IP
		header_up -X-Forwarded-For
		header_up X-Real-IP {http.request.header.Cf-Connecting-Ip}
	}

	@assets path /public/*
	header @assets Cache-Control "public, max-age=604800"

	header {
		-Server
	}
}
```

Then validate and reload Caddy:

```sh
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
```

---

## Common Operations

```sh
# Follow live logs
sudo journalctl -u firodata -f

# Check sync status directly from chain.redb
sudo -u firodata /usr/local/bin/firodata --data-dir /var/lib/firodata status

# Check HTTP health endpoint
curl -sS http://127.0.0.1:7777/api/v1/status

# Restart service cleanly (flushes redb & closes P2P sockets gracefully on SIGINT)
sudo systemctl restart firodata
```

## Optional Runtime Flags

Pass via `--extra-args` on `deploy.sh` or edit `/etc/default/firodata` and restart `firodata.service`:
- `FIRODATA_CACHE_MB=1024` — increase `redb` cache during Initial Block Download (IBD) for faster indexing.
- Tor v3 `.onion` probing is **enabled by default** via the embedded pure-Rust Arti client (state/cache under `/var/lib/firodata/arti`). Pass `--no-tor` (or `FIRODATA_NO_TOR=true`) to disable Tor probing, or `--socks5 127.0.0.1:9050` to use an external Tor daemon instead.
- `--geoip-city /path/to/City.mmdb --geoip-asn /path/to/ASN.mmdb` — switch from cached `ip-api.com` batch lookups to local offline `.mmdb` databases.
