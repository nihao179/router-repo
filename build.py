#!/usr/bin/env python3
"""
Build OpenWrt router artifacts from lists/, scripts/, and optional keys/usign.pub.

  1. Compiles lists/domains.txt (+ optional lists/domains.d/*.txt) into xray-domains.conf.
  2. Compiles lists/ips.txt and lists/exclude.txt (+ optional *.d/*.txt) into
     tunnel-{v4,v6}.txt and exclude-{v4,v6}.txt (expanding ASNs via RIPEstat).
  3. Validates all router scripts (shebang + sh -n) and stamps DEFAULT_REPO_URL
     and optional DEFAULT_USIGN_PUBKEY into router-setup.sh.
  4. Publishes optional normalized usign.pub (1..4 keys), sha256sums.txt, and contents.txt
     directly into release/ for the release branch.

  python3 -I build.py --url-base https://raw.githubusercontent.com/OWNER/REPO/release
"""
import argparse
import glob
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
ASN_RE = re.compile(r"^AS(\d+)$", re.IGNORECASE)

RESERVED_V4 = tuple(ipaddress.IPv4Network(c) for c in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
))

RESERVED_V6 = tuple(ipaddress.IPv6Network(c) for c in (
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64",
    "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
))

ROUTER_SCRIPTS = (
    ("router-setup.sh", "#!/bin/sh"),
    ("xray-sub", "#!/bin/sh"),
    ("xray-router.init", "#!/bin/sh /etc/rc.common"),
    ("xray-nft.init", "#!/bin/sh /etc/rc.common"),
)

MAX_USIGN_KEYS = 4
USIGN_COMMENT_RE = re.compile(r"^untrusted comment: [A-Za-z0-9 ._:/+-]+$")
USIGN_KEY_RE = re.compile(r"^RW[A-Za-z0-9+/]{50,60}={0,2}$")
REPO_URL_RE = re.compile(r"^https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]+$")
ROUTER_DNS_RE = re.compile(r"^127\.0\.0\.1#([1-9][0-9]{0,4})$")

_ASN_MEMO = {}
_MAX_RIPE_BYTES = 32 * 1024 * 1024


def die(msg):
    sys.exit(f"ERROR: {msg}")


def validate_local_dns(target, flag_name):
    """Validate dnsmasq local target against 127.0.0.1#<port>."""
    m = ROUTER_DNS_RE.match(target)
    if not m or not (1 <= int(m.group(1)) <= 65535):
        die(f"{flag_name}: expected 127.0.0.1#<1-65535>, got {target!r}")
    return target


def clean_out_dir(out_dir):
    """Safely clear stale artifacts in out_dir before building release/."""
    real_out = os.path.realpath(out_dir)
    real_here = os.path.realpath(HERE)
    if real_out in ("/", real_here) or real_here.startswith(real_out + os.sep):
        die(f"refusing to clean unsafe --out path: {out_dir!r}")
    if os.path.isdir(out_dir):
        for entry in os.listdir(out_dir):
            path = os.path.join(out_dir, entry)
            if os.path.islink(path) or os.path.isfile(path):
                os.unlink(path)
            else:
                shutil.rmtree(path)
    else:
        os.makedirs(out_dir, exist_ok=True)


def save(path, data):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(data)


def collect_list_files(lists_dir, base_name):
    """Collect lists/<name>.txt (if present) plus sorted lists/<name>.d/*.txt drop-ins."""
    paths = []
    main_file = os.path.join(lists_dir, f"{base_name}.txt")
    if os.path.isfile(main_file):
        paths.append(main_file)
    drop_dir = os.path.join(lists_dir, f"{base_name}.d")
    if os.path.isdir(drop_dir):
        paths.extend(sorted(glob.glob(os.path.join(drop_dir, "*.txt"))))
    return paths


def read_domains(paths):
    """Parse, deduplicate, and strictly validate domain list files."""
    domains = set()
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for n, raw in enumerate(f, 1):
                line = raw.split("#", 1)[0].strip().lower()
                if not line:
                    continue
                if not DOMAIN_RE.match(line) or len(line) > 253:
                    die(f"{path}:{n}: invalid domain {line!r}")
                domains.add(line)
    return sorted(domains)


def fetch_asn_prefixes(asn_num, asn_cache, source_label):
    """Fetch announced prefixes for AS<N> from RIPEstat, with per-ASN JSON cache fallback."""
    memo_key = (asn_num, os.path.abspath(asn_cache))
    if memo_key in _ASN_MEMO:
        return list(_ASN_MEMO[memo_key])

    url = f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn_num}"
    cache_path = os.path.join(asn_cache, f"AS{asn_num}.json")
    data = None
    last_err = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "router-repo-build/1.0"})
            with urllib.request.urlopen(req, timeout=30) as r:
                raw_bytes = r.read(_MAX_RIPE_BYTES)
            if len(raw_bytes) >= _MAX_RIPE_BYTES:
                raise ValueError("RIPEstat response exceeded 32 MiB limit")
            payload = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("RIPEstat response is not a JSON object")
            data_obj = payload.get("data")
            if not isinstance(data_obj, dict):
                raise ValueError("RIPEstat response missing 'data' object")
            prefixes = data_obj.get("prefixes")
            if isinstance(prefixes, list) and prefixes:
                data = payload
                save(cache_path, json.dumps(payload, indent=2) + "\n")
                break
            last_err = "empty prefixes list in RIPEstat response"
        except (OSError, ValueError, TypeError) as e:
            last_err = str(e)
        if attempt < 2:
            time.sleep(2 * (attempt + 1))

    if data is None:
        if os.path.exists(cache_path):
            print(
                f"WARNING: {source_label}: RIPEstat failed for AS{asn_num} ({last_err}); using cached {cache_path}",
                file=sys.stderr,
            )
            try:
                with open(cache_path, encoding="utf-8") as f:
                    data = json.load(f)
            except (OSError, ValueError) as e:
                die(f"{source_label}: failed reading cached {cache_path}: {e}")
            if not isinstance(data, dict) or not isinstance(data.get("data"), dict):
                die(f"{source_label}: cached {cache_path} has invalid JSON structure")
        else:
            die(f"{source_label}: RIPEstat failed for AS{asn_num} ({last_err}) and no cache at {cache_path}")

    prefixes = data.get("data", {}).get("prefixes")
    if not isinstance(prefixes, list):
        die(f"{source_label}: AS{asn_num} returned invalid prefixes list")

    nets = []
    for item in prefixes:
        if not isinstance(item, dict):
            continue
        p = item.get("prefix")
        if not p:
            continue
        try:
            nets.append(ipaddress.ip_network(p, strict=True))
        except ValueError as e:
            die(f"{source_label}: AS{asn_num} returned invalid prefix {p!r}: {e}")
    _ASN_MEMO[memo_key] = nets
    return list(nets)


def check_prefix_sane(net, label):
    """Refuse broken / overly broad prefixes (0.0.0.0/0, ::/0, < /8 v4, < /16 v6)."""
    if net.version == 4 and net.prefixlen < 8:
        die(f"{label}: prefix {net} is too broad (IPv4 prefixlen < 8)")
    if net.version == 6 and net.prefixlen < 16:
        die(f"{label}: prefix {net} is too broad (IPv6 prefixlen < 16)")


def strip_reserved(nets, reserved):
    """Exclude reserved/private/multicast/FakeDNS ranges from a list of IPv4 or IPv6 networks."""
    current = list(nets)
    for bad in reserved:
        nxt = []
        for net in current:
            if not net.overlaps(bad):
                nxt.append(net)
            elif bad.supernet_of(net) or net == bad:
                continue
            else:
                nxt.extend(net.address_exclude(bad))
        current = nxt
    return current


def parse_ip_lists(paths, asn_cache, strip_private=True):
    """Parse IP/CIDR/range/ASN list files into collapsed (v4, v6, asn_counts)."""
    v4, v6, asn_counts = [], [], {}
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for n, raw in enumerate(f, 1):
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                label = f"{path}:{n}"
                m = ASN_RE.match(line)
                if m:
                    asn_num = int(m.group(1))
                    if not (1 <= asn_num <= 4294967295):
                        die(f"{label}: ASN out of range: {line!r}")
                    nets = fetch_asn_prefixes(asn_num, asn_cache, label)
                    asn_counts[f"AS{asn_num}"] = len(nets)
                    for net in nets:
                        check_prefix_sane(net, f"{label} (AS{asn_num})")
                        (v4 if net.version == 4 else v6).append(net)
                    continue
                if "-" in line:
                    parts = [p.strip() for p in line.split("-")]
                    if len(parts) != 2 or not parts[0] or not parts[1]:
                        die(f"{label}: invalid IP range {line!r}")
                    try:
                        start = ipaddress.ip_address(parts[0])
                        end = ipaddress.ip_address(parts[1])
                    except ValueError as e:
                        die(f"{label}: invalid IP range {line!r}: {e}")
                    if start.version != end.version:
                        die(f"{label}: mixed IPv4/IPv6 range {line!r}")
                    if start > end:
                        die(f"{label}: reversed IP range {line!r}")
                    for net in ipaddress.summarize_address_range(start, end):
                        check_prefix_sane(net, label)
                        (v4 if net.version == 4 else v6).append(net)
                    continue
                if "/" in line:
                    try:
                        net = ipaddress.ip_network(line, strict=True)
                    except ValueError as e:
                        die(f"{label}: invalid CIDR {line!r}: {e}")
                    check_prefix_sane(net, label)
                    (v4 if net.version == 4 else v6).append(net)
                    continue
                try:
                    addr = ipaddress.ip_address(line)
                except ValueError as e:
                    die(f"{label}: invalid IP/CIDR/range/ASN {line!r}: {e}")
                net = ipaddress.ip_network(addr)
                (v4 if net.version == 4 else v6).append(net)

    if strip_private:
        v4 = strip_reserved(v4, RESERVED_V4)
        v6 = strip_reserved(v6, RESERVED_V6)
    v4 = list(ipaddress.collapse_addresses(v4))
    v6 = list(ipaddress.collapse_addresses(v6))
    return v4, v6, asn_counts


def verify_shell_script(path, expected_shebang):
    """Fail-closed check: non-empty, expected shebang, and passes `sh -n`."""
    try:
        with open(path, encoding="utf-8") as f:
            content = f.read()
    except OSError as e:
        die(f"{path}: {e}")
    if not content.strip():
        die(f"{path}: script is empty")
    first_line = content.splitlines()[0].strip()
    if first_line != expected_shebang:
        die(f"{path}: expected shebang {expected_shebang!r}, got {first_line!r}")
    r = subprocess.run(["sh", "-n", path], capture_output=True, text=True)
    if r.returncode != 0:
        die(f"{path}: sh -n syntax check failed:\n{(r.stdout + r.stderr).strip()}")


def read_usign_pubkey(path):
    """Read and strictly validate 1..4 signify/usign Ed25519 public keys (optional)."""
    if not path or not os.path.exists(path):
        return ""
    try:
        with open(path, encoding="utf-8") as f:
            lines = [ln.strip() for ln in f if ln.strip()]
    except OSError as e:
        die(f"{path}: {e}")
    if not lines or len(lines) % 2 != 0 or len(lines) // 2 > MAX_USIGN_KEYS:
        die(f"{path}: expected 1..{MAX_USIGN_KEYS} signify/usign public keys")
    seen = set()
    out = []
    for i in range(0, len(lines), 2):
        comment, key = lines[i], lines[i + 1]
        if not USIGN_COMMENT_RE.match(comment) or not USIGN_KEY_RE.match(key):
            die(f"{path}: invalid signify/usign public key at entry {i // 2 + 1}")
        if key in seen:
            die(f"{path}: duplicate signify/usign public key at entry {i // 2 + 1}")
        seen.add(key)
        out.extend((comment, key))
    return "\n".join(out)


def stamp_router_setup(src, dst, repo_url, usign_pubkey):
    """Embed DEFAULT_REPO_URL and optional DEFAULT_USIGN_PUBKEY into release/router-setup.sh."""
    if not REPO_URL_RE.match(repo_url):
        die(f"invalid router repo URL for embedding: {repo_url!r}")
    try:
        with open(src, encoding="utf-8") as f:
            text = f.read()
    except OSError as e:
        die(f"{src}: {e}")
    if 'DEFAULT_REPO_URL=""' not in text or 'DEFAULT_USIGN_PUBKEY=""' not in text:
        die(f"{src}: missing DEFAULT_REPO_URL/DEFAULT_USIGN_PUBKEY placeholders")
    text = text.replace('DEFAULT_REPO_URL=""', f"DEFAULT_REPO_URL='{repo_url}'", 1)
    if usign_pubkey:
        text = text.replace('DEFAULT_USIGN_PUBKEY=""', f"DEFAULT_USIGN_PUBKEY='{usign_pubkey}'", 1)
    save(dst, text)
    os.chmod(dst, 0o755)
    verify_shell_script(dst, "#!/bin/sh")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url-base", required=True, help="base URL where the release branch is served from")
    ap.add_argument("--out", default=os.path.join(HERE, "release"), help="output directory (default: ./release)")
    ap.add_argument("--lists-dir", default=os.path.join(HERE, "lists"), help="directory containing list files")
    ap.add_argument("--scripts-dir", default=os.path.join(HERE, "scripts"), help="directory containing router scripts")
    ap.add_argument("--asn-cache", default=os.path.join(HERE, ".asn-cache"),
                    help="directory for cached RIPEstat ASN JSON responses")
    ap.add_argument("--router-dns", default="127.0.0.1#5353", help="dnsmasq upstream target for domains.txt")
    ap.add_argument("--router-doh-dns", default="127.0.0.1#5053",
                    help="dnsmasq local DoH target used to keep --url-base host off FakeDNS")
    ap.add_argument("--usign-pubkey", default=os.path.join(HERE, "keys", "usign.pub"),
                    help="optional signify/usign public key file (1..4 keys)")
    a = ap.parse_args()

    url_base = a.url_base.rstrip("/")
    validate_local_dns(a.router_dns, "--router-dns")
    validate_local_dns(a.router_doh_dns, "--router-doh-dns")
    if a.router_dns == a.router_doh_dns:
        die("--router-dns and --router-doh-dns must differ")

    out_dir = a.out
    clean_out_dir(out_dir)

    domains = read_domains(collect_list_files(a.lists_dir, "domains"))
    conf_lines = ["# Generated by build.py — do not edit on router\n"]
    for d in domains:
        conf_lines.append(f"server=/{d}/{a.router_dns}\n")
        conf_lines.append(f"rebind-domain-ok=/{d}/\n")

    repo_host = (urllib.parse.urlsplit(url_base).hostname or "").strip().lower()
    if repo_host and DOMAIN_RE.match(repo_host):
        if repo_host in domains:
            parent_hint = ".".join(repo_host.split(".")[1:])
            die(
                f"lists/domains: cannot FakeDNS-proxy exact release host {repo_host!r} "
                f"(--url-base {url_base}); list its parent domain (e.g. {parent_hint}) "
                f"if you want sibling subdomains proxied while keeping {repo_host} on DoH"
            )
        if any(repo_host.endswith("." + d) for d in domains):
            conf_lines.append("# Keep release host on local DoH so router updates bypass FakeDNS\n")
            conf_lines.append(f"server=/{repo_host}/{a.router_doh_dns}\n")

    save(os.path.join(out_dir, "xray-domains.conf"), "".join(conf_lines))

    tun_v4, tun_v6, tun_asns = parse_ip_lists(
        collect_list_files(a.lists_dir, "ips"), a.asn_cache, strip_private=True
    )
    exc_v4, exc_v6, exc_asns = parse_ip_lists(
        collect_list_files(a.lists_dir, "exclude"), a.asn_cache, strip_private=False
    )

    save(os.path.join(out_dir, "tunnel-v4.txt"), "".join(f"{n}\n" for n in tun_v4))
    save(os.path.join(out_dir, "tunnel-v6.txt"), "".join(f"{n}\n" for n in tun_v6))
    save(os.path.join(out_dir, "exclude-v4.txt"), "".join(f"{n}\n" for n in exc_v4))
    save(os.path.join(out_dir, "exclude-v6.txt"), "".join(f"{n}\n" for n in exc_v6))

    usign_pubkey = read_usign_pubkey(a.usign_pubkey)
    if usign_pubkey:
        save(os.path.join(out_dir, "usign.pub"), usign_pubkey + "\n")

    scripts_published = 0
    for script_name, shebang in ROUTER_SCRIPTS:
        src = os.path.join(a.scripts_dir, script_name)
        if not os.path.isfile(src):
            die(f"required script missing: {src}")
        verify_shell_script(src, shebang)
        dst = os.path.join(out_dir, script_name)
        if script_name == "router-setup.sh":
            stamp_router_setup(src, dst, url_base, usign_pubkey)
        else:
            shutil.copy2(src, dst)
            os.chmod(dst, 0o755)
        scripts_published += 1

    sums = []
    for fname in sorted(os.listdir(out_dir)):
        if fname in ("sha256sums.txt", "sha256sums.txt.sig", "contents.txt"):
            continue
        fpath = os.path.join(out_dir, fname)
        if not os.path.isfile(fpath):
            continue
        with open(fpath, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        sums.append(f"{digest}  {fname}\n")
    save(os.path.join(out_dir, "sha256sums.txt"), "".join(sums))

    all_asns = {**tun_asns, **exc_asns}
    asn_note = " (ASNs: " + ", ".join(f"{k}={v}" for k, v in sorted(all_asns.items())) + ")" if all_asns else ""
    key_count = len(usign_pubkey.splitlines()) // 2 if usign_pubkey else 0
    pub_note = f" ({key_count} usign pubkey{'s' if key_count != 1 else ''} published/embedded)" if key_count else ""
    summary = (
        f"router: {len(domains)} domains, "
        f"tunnel {len(tun_v4)} v4 / {len(tun_v6)} v6, "
        f"exclude {len(exc_v4)} v4 / {len(exc_v6)} v6, "
        f"{scripts_published} scripts{pub_note}{asn_note}"
    )
    stamp = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    save(os.path.join(out_dir, "contents.txt"), f"Built {stamp}\n{summary}\n")
    print(summary)


if __name__ == "__main__":
    main()
