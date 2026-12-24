# OpenWrt Xray Router Scripts & Lists

Self-contained GitHub repository for building, signing, and publishing OpenWrt `25.12.6` router scripts (`xray-sub`, `router-setup.sh`, `apk`-safe init services) and routing lists (`dnsmasq` FakeDNS domains + `nftables` IPv4/IPv6/ASN sets) to the `release` branch.

## Repository Structure

| Path | Purpose |
|---|---|
| `lists/` | Editable routing inputs: `domains.txt`, `ips.txt`, `exclude.txt`. Also supports optional drop-in directories `domains.d/*.txt`, `ips.d/*.txt`, and `exclude.d/*.txt` (automatically merged and deduplicated). |
| `scripts/` | OpenWrt scripts: `router-setup.sh`, `xray-sub`, `xray-router.init`, `xray-nft.init`. Validated (`sh -n` + shebang check) on every build. |
| `keys/` | Optional `usign.pub` (1–4 concatenated `signify`/`usign` public keys for signing and zero-touch key rotation). Never commit `*.sec`. |
| `templates/` | Reference `router-template.json` for your Remnawave panel (`Templates -> Xray JSON -> Router`). Not published to `release`. |
| `build.py` | Compiles lists, expands ASNs via RIPEstat (cached in `.asn-cache/`), validates scripts, stamps `router-setup.sh`, and writes `release/`. |
| `.github/workflows/build.yml` | Builds every Monday (ASN refresh), on manual dispatch, and on pushes to `main`. Force-pushes a single clean commit to `release`. |

## Published Artifacts (`release` branch)

Served directly from the root of the `release` branch:
`https://raw.githubusercontent.com/OWNER/REPO/release/<file>`

| File | Used by |
|---|---|
| `xray-domains.conf` | OpenWrt `dnsmasq` (`conf-dir` drop-in with `server=` + `rebind-domain-ok=`) |
| `tunnel-v4.txt`, `tunnel-v6.txt` | OpenWrt `table inet xray` `@tunnel_v4` / `@tunnel_v6` sets |
| `exclude-v4.txt`, `exclude-v6.txt` | OpenWrt `table inet xray` `@exclude_v4` / `@exclude_v6` sets |
| `router-setup.sh`, `xray-sub`, `xray-router.init`, `xray-nft.init` | OpenWrt installer, manager, and `apk`-safe init services |
| `usign.pub` | Active `signify`/`usign` public key(s) (published when `keys/usign.pub` is present) |
| `sha256sums.txt` (+ optional `sha256sums.txt.sig`) | SHA-256 checksums for all published files (signed when `ROUTER_SIGN_KEY` secret is set) |
| `contents.txt` | Build timestamp, list counts, script count, and ASN expansion summary |

## Before Your First Push

1. Populate `lists/domains.txt`, `lists/ips.txt`, and `lists/exclude.txt` (via local editor or the GitHub web editor).
2. *(Recommended)* Generate an offline `signify` keypair with matching basenames outside the repository (avoid OpenWrt `usign -G` so the key header matches `signify-openbsd`):
   ```sh
   signify -G -n -c "router-2026-12" -p /tmp/router.pub -s /tmp/router.sec
   # Debian/Ubuntu: signify-openbsd -G -n -c "router-2026-12" -p /tmp/router.pub -s /tmp/router.sec
   cp /tmp/router.pub keys/usign.pub
   ```
   Add the contents of `/tmp/router.sec` as the GitHub repository secret `ROUTER_SIGN_KEY`, commit `keys/usign.pub`, and remove the local secret copy (`shred -u /tmp/router.sec || rm -f /tmp/router.sec`). Never commit `*.sec` or `*.key` files.

## One-Click OpenWrt Install

When `keys/usign.pub` and `ROUTER_SIGN_KEY` are configured, `build.py` embeds both `DEFAULT_REPO_URL` and `DEFAULT_USIGN_PUBKEY` into `release/router-setup.sh` and CI verifies the signature before publishing.

```sh
wget -qO /tmp/router-setup.sh "https://raw.githubusercontent.com/OWNER/REPO/release/router-setup.sh" \
  && sh /tmp/router-setup.sh --mode lan-only --sub-url 'https://sub.example.com/<sub_prefix>/<shortUuid>' \
  && rm -f /tmp/router-setup.sh
xray-sub sync
```

Use `--mode guest-doh` instead of `--mode lan-only` for an isolated `br-guest` network with dedicated DoH DNS. `templates/router-template.json` assumes OpenWrt's default LAN address `192.168.1.1/24` (and `192.168.2.1/24` for `guest-doh`). Pass `--local` if installing offline from a root-owned directory instead of fetching from GitHub. Set `AUTO_UPDATE=1` in `/etc/xray-sub/env` to let daily `xray-sub sync` update the script and signing keys automatically.

## Rotating the Signing Key (Zero-Touch for Clients)

`keys/usign.pub` accepts 1–4 concatenated `signify`/`usign` public key pairs (2 lines each). Routers verify against every key in `/etc/xray-sub/usign.pub` and automatically sync the published `usign.pub` once verified by a currently trusted key (with a self-verification guard preventing lockout).

**Routine 2-step rotation:**
1. **Phase 1 (announce new key):** Generate `k2.pub` / `k2.sec` (`-c "router-YYYY-MM"`), append `k2.pub` to `keys/usign.pub` (`[K1, K2]`), commit & push. Wait a grace window (e.g. 7–14 days) for routers to sync.
2. **Phase 2 (cut over & revoke old key):** Update the GitHub secret `ROUTER_SIGN_KEY` to `k2.sec` **first**, then remove `k1.pub` from `keys/usign.pub` (`[K2]`), commit & push.

**Optional offline standby key (1-step recovery):** Keep `[K_active, K_standby]` in `keys/usign.pub` with `K_standby.sec` stored offline only. If `ROUTER_SIGN_KEY` is lost or compromised, switch `ROUTER_SIGN_KEY` to `K_standby.sec`, update `keys/usign.pub` to `[K_standby, K_new_standby]`, and push.

## Local Build Test

```sh
python3 -I build.py --url-base https://raw.githubusercontent.com/OWNER/REPO/release
```
