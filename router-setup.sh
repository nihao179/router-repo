#!/bin/sh
# router-setup.sh — Idempotent OpenWrt 25.12.6 setup for xray-sub + nftables TPROXY + DoH.
# Targets fresh OpenWrt installs with default config + basic settings.
#
# Modes:
#   lan-only   (default) Single dnsmasq on br-lan; no guest interface/zone
#   guest-doh  br-guest (192.168.2.0/24) isolated -> wan; second isolated dnsmasq + DoH
#
# Usage:
#   sh router-setup.sh [--mode MODE] [--guest-dns 1.1.1.3,1.0.0.3]
#                      [--repo-url URL] [--pubkey FILE] [--local]
#                      [--allow-insecure-http] [--sub-url URL]
#                      [--lists-url URL] [--auto-update 0|1] [--skip-packages]

set -eu

DEFAULT_REPO_URL='https://raw.githubusercontent.com/nihao179/router-repo/release'
DEFAULT_USIGN_PUBKEY='untrusted comment: router-2026-12-active public key
RWSKxXcpycpkURVSMmWeDfXkpbVUf+YWCyyenq7B4u2McTAtuEMlFqbf
untrusted comment: router-2026-12-standby public key
RWRCrCEG0ZLqudrUs2oiyMEtuQX7SQRX941hL0Lqv0NWRhavdS8AnmXt'

MODE="lan-only"
GUEST_DNS="1.1.1.3,1.0.0.3"
REPO_URL=""
PUBKEY_ARG=""
USE_LOCAL=0
ALLOW_INSECURE_HTTP=0
SUB_URL=""
LISTS_URL=""
AUTO_UPDATE=""
SKIP_PACKAGES=0

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
TMP=
CR=$(printf '\r')
LF='
'

log() { echo "router-setup: $*" >&2; }
die() { log "error: $*"; exit 1; }

check_no_ctrl() {
	_k=$1 _v=$2
	case "$_v" in
	*"$LF"*|*"$CR"*) die "invalid control character in $_k" ;;
	esac
	[ "$(printf '%s' "$_v" | tr -d '\001-\037\177')" = "$_v" ] || die "invalid control character in $_k"
}

while [ "$#" -gt 0 ]; do
	case "$1" in
	--mode) MODE=${2:?missing --mode value}; shift 2 ;;
	--guest-dns) GUEST_DNS=${2:?missing --guest-dns value}; shift 2 ;;
	--repo-url) REPO_URL=${2:?missing --repo-url value}; shift 2 ;;
	--pubkey) PUBKEY_ARG=${2:?missing --pubkey value}; shift 2 ;;
	--local) USE_LOCAL=1; shift ;;
	--allow-insecure-http) ALLOW_INSECURE_HTTP=1; shift ;;
	--sub-url) SUB_URL=${2:?missing --sub-url value}; shift 2 ;;
	--lists-url) LISTS_URL=${2:?missing --lists-url value}; shift 2 ;;
	--auto-update) AUTO_UPDATE=${2:?missing --auto-update value}; shift 2 ;;
	--skip-packages) SKIP_PACKAGES=1; shift ;;
	-h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) die "unknown argument: $1" ;;
	esac
done

check_no_ctrl "--mode" "$MODE"
check_no_ctrl "--guest-dns" "$GUEST_DNS"
[ -z "$REPO_URL" ] || check_no_ctrl "--repo-url" "$REPO_URL"
[ -z "$PUBKEY_ARG" ] || check_no_ctrl "--pubkey" "$PUBKEY_ARG"
[ -z "$SUB_URL" ] || check_no_ctrl "--sub-url" "$SUB_URL"
[ -z "$LISTS_URL" ] || check_no_ctrl "--lists-url" "$LISTS_URL"
[ -z "$AUTO_UPDATE" ] || check_no_ctrl "--auto-update" "$AUTO_UPDATE"

case "$MODE" in
lan-only|guest-doh) ;;
*) die "invalid --mode '$MODE' (expected lan-only or guest-doh)" ;;
esac

if [ -n "$AUTO_UPDATE" ]; then
	case "$AUTO_UPDATE" in
	0|1) ;;
	*) die "invalid --auto-update '$AUTO_UPDATE' (expected 0 or 1)" ;;
	esac
fi

awk -v list="$GUEST_DNS" '
	BEGIN {
		n = split(list, a, ",")
		cnt = 0
		for (i = 1; i <= n; i++) {
			if (a[i] == "") continue
			if (a[i] !~ /^[0-9A-Fa-f:.#]+$/) exit 1
			cnt++
		}
		if (cnt < 1) exit 1
	}
' || die "invalid --guest-dns '$GUEST_DNS' (expected comma-separated IPs, e.g. 1.1.1.3,1.0.0.3)"

[ "$(id -u)" -eq 0 ] || die "must be run as root"
[ -f /etc/openwrt_release ] || die "/etc/openwrt_release not found — refusing to run on non-OpenWrt host"

TMP=$(mktemp -d /tmp/router-setup.XXXXXX)
chmod 700 "$TMP"
trap 'rm -rf "$TMP"' EXIT

check_url_scheme() {
	url=$1
	case "$url" in
	https://*) return 0 ;;
	http://*)
		[ "$ALLOW_INSECURE_HTTP" = 1 ] && return 0
		die "refusing insecure http:// URL ($url); use https:// or pass --allow-insecure-http"
		;;
	*) die "unsupported URL scheme: $url" ;;
	esac
}

check_safe_local_path() {
	_csl_p=$1
	_csl_meta=$(ls -ldn "$_csl_p" 2>/dev/null) || die "cannot inspect $_csl_p"
	printf '%s\n' "$_csl_meta" | awk '
		$3 != 0 { exit 1 }
		substr($1, 6, 1) == "w" || substr($1, 9, 1) == "w" { exit 1 }
	' || die "refusing local install from non-root or group/world-writable path: $_csl_p"
}

validate_usign_pubkey() {
	awk '
		/^[[:space:]]*$/ { next }
		state == 0 {
			if ($0 !~ /^untrusted comment: [A-Za-z0-9 ._:\/+-]+$/) exit 1
			state = 1
			next
		}
		state == 1 {
			if ($0 !~ /^RW[A-Za-z0-9+\/]{50,60}={0,2}$/) exit 1
			if (seen[$0]++) exit 1
			keys++
			state = 0
			next
		}
		END { if (state != 0 || keys < 1 || keys > 4) exit 1 }
	' "$1"
}

SETUP_PROXY=""
if [ -f /etc/xray-sub/env ]; then
	_env_meta=$(ls -ldn /etc/xray-sub/env 2>/dev/null || true)
	if [ -n "$_env_meta" ] && printf '%s\n' "$_env_meta" | awk '$3 == 0 { exit 0 } { exit 1 }'; then
		SETUP_PROXY=$(awk -F'=' '
			$1 == "PROXY" {
				v = substr($0, 7)
				gsub(/^["'\'']|["'\'']$/, "", v)
				print v
				exit
			}
		' /etc/xray-sub/env)
	fi
fi
[ -n "$SETUP_PROXY" ] || SETUP_PROXY="192.168.1.1:3080"

curl_fetch() {
	out=$1 url=$2
	check_url_scheme "$url"
	if [ "$ALLOW_INSECURE_HTTP" = 1 ]; then
		_proto='=https,http'
	else
		_proto='=https'
	fi
	if curl -fsSL --proto "$_proto" --proto-redir "$_proto" --tlsv1.2 --connect-timeout 10 --max-time 60 -o "$out" "$url"; then
		return 0
	fi
	if [ -n "$SETUP_PROXY" ]; then
		log "direct fetch failed for $url; retrying via SOCKS $SETUP_PROXY"
		curl -fsSL --proto "$_proto" --proto-redir "$_proto" --tlsv1.2 --connect-timeout 10 --max-time 60 \
			--socks5-hostname "$SETUP_PROXY" -o "$out" "$url" && return 0
	fi
	return 1
}

verify_script_file() {
	fpath=$1 fname=$2
	[ -s "$fpath" ] || die "$fname is empty"
	case "$fname" in
	xray-sub|xray-sub.sh)
		head -n 1 "$fpath" | grep -qx '#!/bin/sh' || die "$fname missing #!/bin/sh shebang"
		grep -q '^# xray-sub ' "$fpath" || die "$fname missing # xray-sub header"
		;;
	*.init)
		head -n 1 "$fpath" | grep -qx '#!/bin/sh /etc/rc.common' || die "$fname missing #!/bin/sh /etc/rc.common shebang"
		;;
	esac
	sh -n "$fpath" || die "$fname failed sh -n syntax check"
}

verify_usign_sig() {
	_vu_pub=$1 _vu_msg=$2 _vu_sig=$3
	_vu_hdr="" _vu_tried=0
	while IFS= read -r _vu_line || [ -n "$_vu_line" ]; do
		[ -n "$_vu_line" ] || continue
		if [ -z "$_vu_hdr" ]; then
			_vu_hdr=$_vu_line
		else
			printf '%s\n%s\n' "$_vu_hdr" "$_vu_line" >"$TMP/try.pub"
			_vu_hdr=""
			_vu_tried=$((_vu_tried + 1))
			if usign -V -q -p "$TMP/try.pub" -m "$_vu_msg" -x "$_vu_sig" 2>/dev/null; then
				rm -f "$TMP/try.pub"
				return 0
			fi
		fi
	done <"$_vu_pub"
	rm -f "$TMP/try.pub"
	[ "$_vu_tried" -gt 0 ] || log "no usable keys found in $_vu_pub"
	return 1
}

atomic_install() {
	src=$1 dst=$2 mode=${3:-755}
	cp "$src" "$dst.new"
	chmod "$mode" "$dst.new"
	mv "$dst.new" "$dst"
}

if [ "$SKIP_PACKAGES" = 0 ]; then
	log "installing required packages via apk"
	apk update
	apk add curl jq xray-core kmod-nft-tproxy https-dns-proxy ca-bundle
fi

# 1. Stage & verify apk-safe scripts and init services before installing anything
LOCAL_SUB=""
[ -f "$SCRIPT_DIR/xray-sub.sh" ] && LOCAL_SUB="$SCRIPT_DIR/xray-sub.sh"
[ -z "$LOCAL_SUB" ] && [ -f "$SCRIPT_DIR/xray-sub" ] && LOCAL_SUB="$SCRIPT_DIR/xray-sub"

if [ "$USE_LOCAL" = 1 ]; then
	FETCH_URL=""
else
	FETCH_URL=${REPO_URL:-${LISTS_URL:-$DEFAULT_REPO_URL}}
fi

ACTIVE_PUBKEY=""
INSTALL_PUBKEY=""
if [ -n "$PUBKEY_ARG" ]; then
	[ -s "$PUBKEY_ARG" ] || die "--pubkey file not found or empty: $PUBKEY_ARG"
	validate_usign_pubkey "$PUBKEY_ARG" || die "invalid signify/usign public key file: $PUBKEY_ARG"
	ACTIVE_PUBKEY="$PUBKEY_ARG"
	INSTALL_PUBKEY="$PUBKEY_ARG"
elif [ -s /etc/xray-sub/usign.pub ]; then
	validate_usign_pubkey /etc/xray-sub/usign.pub || die "invalid signify/usign public key file: /etc/xray-sub/usign.pub"
	ACTIVE_PUBKEY=/etc/xray-sub/usign.pub
elif [ -n "$DEFAULT_USIGN_PUBKEY" ]; then
	printf '%s\n' "$DEFAULT_USIGN_PUBKEY" >"$TMP/embedded.pub"
	validate_usign_pubkey "$TMP/embedded.pub" || die "embedded DEFAULT_USIGN_PUBKEY is invalid"
	ACTIVE_PUBKEY="$TMP/embedded.pub"
	INSTALL_PUBKEY="$TMP/embedded.pub"
fi

if [ -n "$FETCH_URL" ]; then
	base=${FETCH_URL%/}
	check_url_scheme "$base/sha256sums.txt"
	log "fetching & verifying router scripts from $base"
	curl_fetch "$TMP/sha256sums.txt" "$base/sha256sums.txt" || die "failed to fetch $base/sha256sums.txt"
	[ -s "$TMP/sha256sums.txt" ] || die "empty sha256sums.txt from $base"
	awk '
		/^[[:space:]]*$/ { next }
		!/^[0-9a-f]{64}  [A-Za-z0-9._-]+$/ { exit 1 }
	' "$TMP/sha256sums.txt" || die "sha256sums.txt failed format check"

	if [ -n "$ACTIVE_PUBKEY" ]; then
		command -v usign >/dev/null 2>&1 || die "usign not found but pubkey verification requested"
		curl_fetch "$TMP/sha256sums.txt.sig" "$base/sha256sums.txt.sig" || die "failed to fetch $base/sha256sums.txt.sig"
		verify_usign_sig "$ACTIVE_PUBKEY" "$TMP/sha256sums.txt" "$TMP/sha256sums.txt.sig" \
			|| die "usign signature verification FAILED for sha256sums.txt"
		log "usign signature verified OK"
	fi

	for fname in xray-sub xray-router.init xray-nft.init; do
		want=$(awk -v f="$fname" '$2 == f { print $1; exit }' "$TMP/sha256sums.txt")
		[ -n "$want" ] || die "no checksum for $fname in sha256sums.txt"
		curl_fetch "$TMP/$fname" "$base/$fname" || die "failed to fetch $base/$fname"
		got=$(sha256sum "$TMP/$fname" | awk '{ print $1 }')
		[ "$got" = "$want" ] || die "SHA-256 mismatch for $fname (got $got, want $want)"
		verify_script_file "$TMP/$fname" "$fname"
	done

	STAGE_SUB="$TMP/xray-sub"
	STAGE_ROUTER_INIT="$TMP/xray-router.init"
	STAGE_NFT_INIT="$TMP/xray-nft.init"
else
	[ -n "$LOCAL_SUB" ] || die "xray-sub not found locally and no --repo-url/--lists-url provided"
	[ -f "$SCRIPT_DIR/xray-router.init" ] || die "xray-router.init not found locally and no --repo-url/--lists-url provided"
	[ -f "$SCRIPT_DIR/xray-nft.init" ] || die "xray-nft.init not found locally and no --repo-url/--lists-url provided"
	check_safe_local_path "$SCRIPT_DIR"
	check_safe_local_path "$LOCAL_SUB"
	check_safe_local_path "$SCRIPT_DIR/xray-router.init"
	check_safe_local_path "$SCRIPT_DIR/xray-nft.init"
	verify_script_file "$LOCAL_SUB" "xray-sub"
	verify_script_file "$SCRIPT_DIR/xray-router.init" "xray-router.init"
	verify_script_file "$SCRIPT_DIR/xray-nft.init" "xray-nft.init"
	STAGE_SUB="$LOCAL_SUB"
	STAGE_ROUTER_INIT="$SCRIPT_DIR/xray-router.init"
	STAGE_NFT_INIT="$SCRIPT_DIR/xray-nft.init"
fi

atomic_install "$STAGE_SUB" /usr/bin/xray-sub 755
atomic_install "$STAGE_ROUTER_INIT" /etc/init.d/xray-router 755
atomic_install "$STAGE_NFT_INIT" /etc/init.d/xray-nft 755

if [ -x /etc/init.d/xray ]; then
	/etc/init.d/xray stop 2>/dev/null || true
	/etc/init.d/xray disable 2>/dev/null || true
fi
/etc/init.d/xray-router enable
/etc/init.d/xray-nft enable

# 2. Directories & /etc/xray-sub/env (0600)
mkdir -p /etc/xray /etc/xray-sub/servers /etc/xray-sub/lists /etc/dnsmasq.d
chmod 700 /etc/xray-sub /etc/xray-sub/servers
chmod 755 /etc/xray /etc/xray-sub/lists /etc/dnsmasq.d

if [ -n "$INSTALL_PUBKEY" ]; then
	atomic_install "$INSTALL_PUBKEY" /etc/xray-sub/usign.pub 644
fi

ENV_FILE=/etc/xray-sub/env
if [ ! -f "$ENV_FILE" ]; then
	(
		umask 077
		cat >"$ENV_FILE" <<'EOF'
SUB_URL=''
UA='xray-router'
PROXY='192.168.1.1:3080'
MARK='2'
LISTS_BASE_URL=''
AUTO_UPDATE='0'
ALLOW_INSECURE_HTTP='0'
LAN_IF='br-lan'
TPROXY_PORT='1083'
TPROXY_MARK='1'
DNSMASQ_CONF='/etc/dnsmasq.d/xray-domains.conf'
EOF
	)
fi
chmod 600 "$ENV_FILE"

quote_sh() {
	printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

set_env_var() {
	key=$1 val=$2
	[ -n "$val" ] || return 0
	check_no_ctrl "$key" "$val"
	qval=$(quote_sh "$val")
	(
		umask 077
		K=$key V=$qval awk '
			BEGIN { k = ENVIRON["K"]; v = ENVIRON["V"]; done = 0 }
			index($0, k "=") == 1 { print k "=" v; done = 1; next }
			{ print }
			END { if (!done) print k "=" v }
		' "$ENV_FILE" >"$ENV_FILE.new"
	)
	chmod 600 "$ENV_FILE.new"
	mv "$ENV_FILE.new" "$ENV_FILE"
}

EFFECTIVE_LISTS_URL=$LISTS_URL
if [ -z "$EFFECTIVE_LISTS_URL" ]; then
	if ! grep -q '^LISTS_BASE_URL=' "$ENV_FILE" || grep -Eq "^LISTS_BASE_URL=(''|\"\"|)$" "$ENV_FILE"; then
		EFFECTIVE_LISTS_URL=${REPO_URL:-$DEFAULT_REPO_URL}
	fi
fi
set_env_var SUB_URL "$SUB_URL"
set_env_var LISTS_BASE_URL "$EFFECTIVE_LISTS_URL"
set_env_var AUTO_UPDATE "$AUTO_UPDATE"
if [ "$ALLOW_INSECURE_HTTP" = 1 ]; then
	case "$EFFECTIVE_LISTS_URL" in
	http://*) set_env_var ALLOW_INSECURE_HTTP 1 ;;
	esac
fi
if [ -n "$INSTALL_PUBKEY" ]; then
	set_env_var USIGN_PUBKEY /etc/xray-sub/usign.pub
fi

# 3. Network: LAN preflight + dual-stack TPROXY policy routing (table 100, mark 1)
lan_ip=$(uci -q get network.lan.ipaddr || true)
if [ "$MODE" = "guest-doh" ] && [ "$lan_ip" = "192.168.2.1" ]; then
	die "network.lan.ipaddr is 192.168.2.1, which collides with br-guest (192.168.2.1/24)"
fi
if [ -n "$lan_ip" ] && [ "$lan_ip" != "192.168.1.1" ]; then
	log "WARNING: network.lan.ipaddr is $lan_ip (expected 192.168.1.1 for templates/router-template.json and PROXY=192.168.1.1:3080)"
fi
if ! uci -q get network.loopback.ip6addr >/dev/null 2>&1; then
	uci add_list network.loopback.ip6addr='::1/128'
fi

uci set network.xray_tproxy_v4=route
uci set network.xray_tproxy_v4.interface='loopback'
uci set network.xray_tproxy_v4.type='local'
uci set network.xray_tproxy_v4.target='0.0.0.0/0'
uci set network.xray_tproxy_v4.table='100'

uci set network.xray_tproxy_rule_v4=rule
uci set network.xray_tproxy_rule_v4.lookup='100'
uci set network.xray_tproxy_rule_v4.mark='1'

uci set network.xray_tproxy_v6=route6
uci set network.xray_tproxy_v6.interface='loopback'
uci set network.xray_tproxy_v6.type='local'
uci set network.xray_tproxy_v6.target='::/0'
uci set network.xray_tproxy_v6.table='100'

uci set network.xray_tproxy_rule_v6=rule6
uci set network.xray_tproxy_rule_v6.lookup='100'
uci set network.xray_tproxy_rule_v6.mark='1'

# 4. Firewall: enable software flow offloading
uci set firewall.@defaults[0].flow_offloading='1'
uci set firewall.@defaults[0].flow_offloading_hw='0'

# 5. https-dns-proxy (Cloudflare :5053, Google :5054, Quad9 :5055)
[ -x /etc/init.d/https-dns-proxy ] && /etc/init.d/https-dns-proxy stop 2>/dev/null || true

uci set https-dns-proxy.config=main
uci set https-dns-proxy.config.canary_domains_icloud='1'
uci set https-dns-proxy.config.canary_domains_mozilla='1'
uci set https-dns-proxy.config.dnsmasq_config_update='*'
uci set https-dns-proxy.config.force_dns='1'
uci set https-dns-proxy.config.notrack_dns='1'
uci -q delete https-dns-proxy.config.force_dns_port || true
uci add_list https-dns-proxy.config.force_dns_port='53'
uci add_list https-dns-proxy.config.force_dns_port='853'
uci set https-dns-proxy.config.listen_addr='127.0.0.1'
uci set https-dns-proxy.config.force_ip_family='auto'
uci -q delete https-dns-proxy.config.force_dns_src_interface || true
uci add_list https-dns-proxy.config.force_dns_src_interface='lan'

# Remove anonymous https-dns-proxy sections and define explicit named ones
while uci -q delete https-dns-proxy.@https-dns-proxy[0] >/dev/null 2>&1; do :; done

uci set https-dns-proxy.cloudflare=https-dns-proxy
uci set https-dns-proxy.cloudflare.bootstrap_dns='1.1.1.1,1.0.0.1,2606:4700:4700::1111,2606:4700:4700::1001'
uci set https-dns-proxy.cloudflare.resolver_url='https://cloudflare-dns.com/dns-query'
uci set https-dns-proxy.cloudflare.listen_port='5053'

uci set https-dns-proxy.google=https-dns-proxy
uci set https-dns-proxy.google.bootstrap_dns='8.8.8.8,8.8.4.4,2001:4860:4860::8888,2001:4860:4860::8844'
uci set https-dns-proxy.google.resolver_url='https://dns.google/dns-query'
uci set https-dns-proxy.google.listen_port='5054'

uci set https-dns-proxy.quad9=https-dns-proxy
uci set https-dns-proxy.quad9.bootstrap_dns='9.9.9.9,149.112.112.112'
uci set https-dns-proxy.quad9.resolver_url='https://dns.quad9.net/dns-query'
uci set https-dns-proxy.quad9.listen_port='5055'

# 6. Primary LAN dnsmasq settings
uci set dhcp.@dnsmasq[0].rebind_protection='1'
uci set dhcp.@dnsmasq[0].rebind_localhost='1'
uci set dhcp.@dnsmasq[0].nonwildcard='1'
uci set dhcp.@dnsmasq[0].noresolv='1'
uci set dhcp.@dnsmasq[0].confdir='/etc/dnsmasq.d'
uci set dhcp.@dnsmasq[0].localuse='1'
uci -q delete dhcp.@dnsmasq[0].notinterface || true
uci -q delete dhcp.@dnsmasq[0].server || true
uci -q delete dhcp.@dnsmasq[0].doh_server || true
uci -q delete dhcp.@dnsmasq[0].doh_backup_server || true
uci -q delete dhcp.@dnsmasq[0].doh_backup_noresolv || true
uci add_list dhcp.@dnsmasq[0].server='/mask.icloud.com/'
uci add_list dhcp.@dnsmasq[0].server='/mask-h2.icloud.com/'
uci add_list dhcp.@dnsmasq[0].server='/use-application-dns.net/'
uci add_list dhcp.@dnsmasq[0].server='1.1.1.1'
uci add_list dhcp.@dnsmasq[0].server='8.8.8.8'

# 7. Apply selected mode
log "applying mode: $MODE"
case "$MODE" in
lan-only)
	uci -q delete network.guest || true
	uci -q delete network.br_guest || true
	uci -q delete dhcp.guest || true
	uci -q delete dhcp.guest_dns || true
	uci -q delete firewall.guest_zone || true
	uci -q delete firewall.guest_wan || true
	uci -q delete firewall.allow_dhcp_guest || true
	uci -q delete firewall.allow_dns_guest || true
	;;
guest-doh)
	mkdir -p /etc/dnsmasq.guest.d
	chmod 755 /etc/dnsmasq.guest.d

	uci set network.br_guest=device
	uci set network.br_guest.name='br-guest'
	uci set network.br_guest.type='bridge'
	uci set network.br_guest.bridge_empty='1'

	uci set network.guest=interface
	uci set network.guest.device='br-guest'
	uci set network.guest.proto='static'
	uci set network.guest.ipaddr='192.168.2.1'
	uci set network.guest.netmask='255.255.255.0'

	uci set firewall.guest_zone=zone
	uci set firewall.guest_zone.name='guest'
	uci set firewall.guest_zone.input='REJECT'
	uci set firewall.guest_zone.output='ACCEPT'
	uci set firewall.guest_zone.forward='REJECT'
	uci -q delete firewall.guest_zone.network || true
	uci add_list firewall.guest_zone.network='guest'

	uci set firewall.guest_wan=forwarding
	uci set firewall.guest_wan.src='guest'
	uci set firewall.guest_wan.dest='wan'

	uci set firewall.allow_dhcp_guest=rule
	uci set firewall.allow_dhcp_guest.name='Allow-DHCP-Guest'
	uci set firewall.allow_dhcp_guest.src='guest'
	uci set firewall.allow_dhcp_guest.proto='udp'
	uci set firewall.allow_dhcp_guest.dest_port='67'
	uci set firewall.allow_dhcp_guest.target='ACCEPT'

	uci set firewall.allow_dns_guest=rule
	uci set firewall.allow_dns_guest.name='Allow-DNS-Guest'
	uci set firewall.allow_dns_guest.family='ipv4'
	uci set firewall.allow_dns_guest.src='guest'
	uci set firewall.allow_dns_guest.dest_ip='192.168.2.1'
	uci set firewall.allow_dns_guest.dest_port='53'
	uci set firewall.allow_dns_guest.target='ACCEPT'

	uci add_list dhcp.@dnsmasq[0].notinterface='guest'

	uci set dhcp.guest_dns=dnsmasq
	uci set dhcp.guest_dns.domainneeded='1'
	uci set dhcp.guest_dns.boguspriv='1'
	uci set dhcp.guest_dns.rebind_protection='1'
	uci set dhcp.guest_dns.rebind_localhost='1'
	uci set dhcp.guest_dns.localservice='1'
	uci set dhcp.guest_dns.authoritative='1'
	uci set dhcp.guest_dns.nonwildcard='1'
	uci set dhcp.guest_dns.noresolv='1'
	uci set dhcp.guest_dns.localuse='0'
	uci set dhcp.guest_dns.confdir='/etc/dnsmasq.guest.d'
	uci set dhcp.guest_dns.leasefile='/tmp/dhcp.leases.guest'
	uci -q delete dhcp.guest_dns.interface || true
	uci add_list dhcp.guest_dns.interface='guest'
	uci -q delete dhcp.guest_dns.notinterface || true
	uci add_list dhcp.guest_dns.notinterface='loopback'
	uci -q delete dhcp.guest_dns.server || true
	uci -q delete dhcp.guest_dns.doh_server || true
	uci -q delete dhcp.guest_dns.doh_backup_server || true
	uci add_list dhcp.guest_dns.server='/mask.icloud.com/'
	uci add_list dhcp.guest_dns.server='/mask-h2.icloud.com/'
	uci add_list dhcp.guest_dns.server='/use-application-dns.net/'
	OLD_IFS=$IFS
	set -f
	IFS=','
	for s in $GUEST_DNS; do
		[ -n "$s" ] && uci add_list dhcp.guest_dns.server="$s"
	done
	IFS=$OLD_IFS
	set +f

	uci set dhcp.guest=dhcp
	uci set dhcp.guest.interface='guest'
	uci set dhcp.guest.instance='guest_dns'
	uci set dhcp.guest.start='100'
	uci set dhcp.guest.limit='150'
	uci set dhcp.guest.leasetime='12h'

	uci add_list https-dns-proxy.config.force_dns_src_interface='guest'
	;;
esac

uci commit network
uci commit firewall
uci commit dhcp
uci commit https-dns-proxy

# 8. Firewall hotplug hook, sysupgrade.conf & cron persistence
mkdir -p /etc/hotplug.d/firewall
cat >"$TMP/99-xray-nft" <<'EOF'
if [ -x /usr/bin/xray-sub ] && [ -x /etc/init.d/xray-nft ] && /etc/init.d/xray-nft enabled 2>/dev/null; then
	nft list table inet xray >/dev/null 2>&1 || /usr/bin/xray-sub lists apply >/dev/null 2>&1 || true
fi
EOF
atomic_install "$TMP/99-xray-nft" /etc/hotplug.d/firewall/99-xray-nft 644

ensure_trailing_nl() {
	[ -s "$1" ] || return 0
	[ "$(tail -c 1 "$1" | wc -l)" -gt 0 ] || printf '\n' >>"$1"
}

SYSUP=/etc/sysupgrade.conf
touch "$SYSUP"
cp "$SYSUP" "$TMP/sysupgrade.conf.new"
ensure_trailing_nl "$TMP/sysupgrade.conf.new"
for p in /etc/xray/ /etc/xray-sub/ /etc/dnsmasq.d/ /etc/init.d/xray-router /etc/init.d/xray-nft /etc/hotplug.d/firewall/99-xray-nft /usr/bin/xray-sub; do
	grep -Fqx "$p" "$TMP/sysupgrade.conf.new" || echo "$p" >>"$TMP/sysupgrade.conf.new"
done
if [ "$MODE" = "guest-doh" ]; then
	grep -Fqx /etc/dnsmasq.guest.d/ "$TMP/sysupgrade.conf.new" || echo /etc/dnsmasq.guest.d/ >>"$TMP/sysupgrade.conf.new"
fi
atomic_install "$TMP/sysupgrade.conf.new" "$SYSUP" 644

CRON=/etc/crontabs/root
mkdir -p /etc/crontabs
touch "$CRON"
if ! grep -Fq '/usr/bin/xray-sub sync' "$CRON"; then
	cp "$CRON" "$TMP/crontab.new"
	ensure_trailing_nl "$TMP/crontab.new"
	echo '0 8 * * * sleep $(( $(hexdump -n 2 -e '\''/2 "%u"'\'' /dev/urandom 2>/dev/null || echo $$) % 3600 )); /usr/bin/xray-sub sync' >>"$TMP/crontab.new"
	atomic_install "$TMP/crontab.new" "$CRON" 600
fi

# 9. Restart services cleanly
/etc/init.d/network reload || /etc/init.d/network restart
/etc/init.d/firewall restart
/etc/init.d/dnsmasq restart
[ -x /etc/init.d/https-dns-proxy ] && /etc/init.d/https-dns-proxy enable
/etc/init.d/https-dns-proxy restart
/etc/init.d/xray-nft start
/etc/init.d/xray-router restart
/etc/init.d/cron enable
/etc/init.d/cron restart

log "setup complete (mode=$MODE)"
