"""Cloud provider and Tor exit detection from cached prefix lists.

Public reference lists are downloaded once into
~/.local/share/netlens/providers/ and refreshed on a schedule (Tor daily,
the rest weekly). Lookups are local; nothing about your destinations
leaves the machine for this.
"""
import ipaddress, json, os, sys, time, urllib.request
from bisect import bisect_right

import owners

TTL_S = 7 * 24 * 3600
TOR_TTL_S = 24 * 3600

_dir_override = None   # tests point this at a temporary directory
_ensured = set()
_loaded = False
_nets = {}             # name -> ({4: [(start, end, label)], 16: ...}, {version: [starts]})


def _dir():
    if _dir_override:
        return _dir_override
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "netlens", "providers")


def _parse_cidrs(text, label):
    nets = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            try:
                nets.append((ipaddress.ip_network(line, strict=False), label))
            except ValueError:
                pass
    return nets


def _parse_aws(text):
    data = json.loads(text)
    nets = []
    for key, field in (("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix")):
        for p in data.get(key, []):
            try:
                net = ipaddress.ip_network(p[field], strict=False)
            except (KeyError, ValueError):
                continue
            label = "AWS " + " ".join(x for x in (p.get("region", ""), p.get("service", "")) if x)
            nets.append((net, label))
    return nets


def _parse_gcp(text):
    nets = []
    for p in json.loads(text).get("prefixes", []):
        scope = p.get("scope", "")
        label = "GCP" if scope in ("", "google.com") else f"GCP {scope}"
        for field in ("ipv4Prefix", "ipv6Prefix"):
            if p.get(field):
                try:
                    nets.append((ipaddress.ip_network(p[field], strict=False), label))
                except ValueError:
                    pass
    return nets


def _parse_do(text):
    nets = []
    for line in text.splitlines():
        fields = line.split(",")
        if len(fields) < 4 or not fields[0]:
            continue
        try:
            net = ipaddress.ip_network(fields[0], strict=False)
        except ValueError:
            continue
        place = fields[3].strip() or fields[2].strip()
        nets.append((net, f"DigitalOcean · {place}" if place else "DigitalOcean"))
    return nets


def _parse_tor(text):
    nets = []
    for line in text.splitlines():
        if line.startswith("ExitAddress "):
            try:
                addr = ipaddress.ip_address(line.split()[1])
            except (ValueError, IndexError):
                continue
            nets.append((ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}"), "Tor exit node"))
    return nets


# First match wins, so the most actionable labels come first.
SOURCES = [
    {"name": "tor", "file": "tor-exit-addresses.txt", "ttl": TOR_TTL_S,
     "url": "https://check.torproject.org/exit-addresses", "parse": _parse_tor},
    {"name": "aws", "file": "aws-ip-ranges.json", "ttl": TTL_S,
     "url": "https://ip-ranges.amazonaws.com/ip-ranges.json", "parse": _parse_aws},
    {"name": "gcp", "file": "gcp-cloud.json", "ttl": TTL_S,
     "url": "https://www.gstatic.com/ipranges/cloud.json", "parse": _parse_gcp},
    {"name": "digitalocean", "file": "digitalocean-geo.csv", "ttl": TTL_S,
     "url": "https://www.digitalocean.com/geo/google.csv", "parse": _parse_do},
    {"name": "cloudflare-v4", "file": "cloudflare-ips-v4.txt", "ttl": TTL_S,
     "url": "https://www.cloudflare.com/ips-v4",
     "parse": lambda t: _parse_cidrs(t, "Cloudflare")},
    {"name": "cloudflare-v6", "file": "cloudflare-ips-v6.txt", "ttl": TTL_S,
     "url": "https://www.cloudflare.com/ips-v6",
     "parse": lambda t: _parse_cidrs(t, "Cloudflare")},
]


def _download(spec):
    path = os.path.join(_dir(), spec["file"])
    try:
        os.makedirs(_dir(), exist_ok=True)
        request = urllib.request.Request(spec["url"], headers={"User-Agent": "netlens-report"})
        with urllib.request.urlopen(request, timeout=30) as response, \
                open(path + ".tmp", "wb") as out:
            out.write(response.read())
        os.replace(path + ".tmp", path)
    except OSError:
        pass


def _ensure():
    now = time.time()
    for spec in SOURCES:
        name = spec["name"]
        if name in _ensured:
            continue
        path = os.path.join(_dir(), spec["file"])
        try:
            fresh = now - os.path.getmtime(path) < spec["ttl"]
        except OSError:
            fresh = False
        if not fresh:
            _download(spec)
        if os.path.exists(path):
            _ensured.add(name)


def _merge(nets):
    """Disjoint, sorted (start, end, label) ranges for bisect lookups."""
    merged = []
    for start, end, label in sorted(nets):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end), merged[-1][2])
        else:
            merged.append((start, end, label))
    return merged


def _load():
    global _loaded, _nets
    if _loaded:
        return
    _loaded = True
    _ensure()
    _nets = {}
    for spec in SOURCES:
        path = os.path.join(_dir(), spec["file"])
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                parsed = spec["parse"](f.read())
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as error:
            # Lists are optional: a missing or damaged one names nothing.
            print(f"Provider list unreadable ({spec['name']}): {error}", file=sys.stderr)
            continue
        fam = {4: [], 6: []}
        for net, label in parsed:
            fam[net.version].append((int(net.network_address), int(net.broadcast_address), label))
        merged = {v: _merge(lst) for v, lst in fam.items()}
        _nets[spec["name"]] = (merged, {v: [s for s, _, _ in lst] for v, lst in merged.items()})


def lookup(hosts):
    """{host: "AWS us-east-1 · EC2"} for hosts inside a known prefix."""
    _load()
    found = {}
    for host in set(hosts):
        if not owners.public(host):
            continue
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            continue
        value, version = int(addr), addr.version
        for fam, keys in _nets.values():
            table = fam.get(version)
            if not table:
                continue
            i = bisect_right(keys[version], value) - 1
            if i >= 0:
                start, end, label = table[i]
                if start <= value <= end:
                    found[host] = label
                    break
    return found
