"""Who owns an address, from an optional local database. No network lookups.

The database is the free ip2asn-combined.tsv from iptoasn.com (plain or .gz),
placed by the user in ~/.local/share/netlens/. Columns: first address, last
address, AS number, country code, owner.
"""
import bisect, gzip, ipaddress, os, socket, sys, zlib

_cache = {}
_stamp = None


def database():
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    for name in ("ip2asn-combined.tsv", "ip2asn-combined.tsv.gz"):
        path = os.path.join(base, "netlens", name)
        if os.path.isfile(path):
            return path
    return None


def host_of(endpoint):
    host = endpoint.rsplit(":", 1)[0].strip("[]").split("%")[0]
    return host[7:] if host.startswith("::ffff:") and "." in host else host


def public(host):
    """True for a global unicast address, the only kind worth a lookup."""
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return False


def _pack(host):
    return socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)


def _read(path, keys, wanted, named):
    """Put the owner of each wanted address into `named`."""
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as rows:
        for row in rows:
            fields = row.rstrip("\n").split("\t")
            if len(fields) < 5 or fields[2] == "0":
                continue
            try:
                first, last = _pack(fields[0]), _pack(fields[1])
            except (OSError, ValueError):
                continue
            size = len(first)
            at = bisect.bisect_left(keys[size], first)
            while at < len(keys[size]) and keys[size][at] <= last:
                named[wanted[size][at][1]] = f"{fields[4][:48]} ({fields[3]})"
                at += 1


def lookup(hosts, path=None):
    """{host: "Owner (CC)"} for the public hosts the database knows."""
    global _stamp
    path = path or database()
    if not path:
        return {}
    stamp = (path, os.path.getmtime(path))
    if stamp != _stamp:
        _cache.clear()
        _stamp = stamp
    wanted = {4: [], 16: []}
    for host in set(hosts) - set(_cache):
        try:
            if not ipaddress.ip_address(host).is_global:
                continue
            packed = _pack(host)
        except (ValueError, OSError):
            continue
        wanted[len(packed)].append((packed, host))
    if wanted[4] or wanted[16]:
        for found in wanted.values():
            found.sort()
        keys = {size: [k for k, _ in found] for size, found in wanted.items()}
        named = {}
        try:
            _read(path, keys, wanted, named)
        except (OSError, EOFError, ValueError, zlib.error) as error:
            # Names are optional: a damaged database must not stop the report.
            print(f"Owner database unreadable: {error}", file=sys.stderr)
        else:
            for found in wanted.values():
                for _, host in found:
                    _cache[host] = named.get(host)
    return {h: _cache[h] for h in hosts if _cache.get(h)}
