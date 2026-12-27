"""Optional online enrichment for destination addresses.

Off unless the user turns it on in the report window. Each public address is
looked up once through the free ipctl.io API and cached on disk, so a
destination costs one request, ever. There is no API key and no account.
Failures are retried after an hour and never block the report.
"""
import json, os, time, urllib.request
from concurrent.futures import ThreadPoolExecutor

import owners

TTL_S = 7 * 24 * 3600      # a known answer is kept for a week
RETRY_S = 3600             # a failed lookup is retried after an hour
API = "https://api.ipctl.io/v1/ip/{}"
MAX_WORKERS = 3

_store_override = None     # tests point this at a temporary file
_cache = {}                # host -> (stamp, info | None)
_loaded = False


def _store():
    if _store_override:
        return _store_override
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "netlens", "lookups.json")


def _pref_path():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "netlens", "report.json")


def enrich_enabled():
    try:
        with open(_pref_path()) as prefs:
            return bool(json.load(prefs).get("enrich", False))
    except (OSError, ValueError):
        return False


def set_enrich_enabled(on):
    path = _pref_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        try:
            with open(path) as prefs:
                data = json.load(prefs)
        except (OSError, ValueError):
            data = {}
        data["enrich"] = bool(on)
        with open(path, "w") as prefs:
            json.dump(data, prefs)
    except OSError:
        pass


def _load():
    global _loaded
    if _loaded:
        return
    _loaded = True
    try:
        with open(_store()) as store:
            for host, (stamp, info) in json.load(store).items():
                _cache[host] = (stamp, info)
    except (OSError, ValueError):
        pass


def _save():
    cutoff = time.time() - TTL_S
    fresh = {host: [stamp, info] for host, (stamp, info) in _cache.items() if stamp >= cutoff}
    try:
        path = _store()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as store:
            json.dump(fresh, store)
        os.replace(tmp, path)
    except OSError:
        pass


def _fetch(host):
    request = urllib.request.Request(API.format(host),
                                     headers={"User-Agent": "netlens-report"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            payload = json.load(response)
    except (OSError, ValueError):
        return None
    data = payload.get("data") if isinstance(payload, dict) else {}
    if not isinstance(data, dict) or not data.get("ip"):
        return None
    try:
        asn = data.get("asn") if isinstance(data.get("asn"), dict) else {}
        geo = data.get("geo") if isinstance(data.get("geo"), dict) else {}
        prefix = data.get("prefix") if isinstance(data.get("prefix"), dict) else {}
        routes = [r for r in (data.get("bgp_routes") or []) if isinstance(r, dict)]
        rpki = (prefix.get("rpki_status")
                or (routes[0].get("rpki_status") if routes else "") or "")
        info = {"asn": asn.get("asn") or prefix.get("asn"),
                "name": asn.get("name") or "",
                "prefix": prefix.get("prefix") or "",
                "rpki": rpki,
                "country": geo.get("country_code") or asn.get("country_code") or "",
                "city": geo.get("city") or "",
                "ptr": data.get("reverse_dns") or ""}
    except (AttributeError, TypeError):
        return None
    return info if any(info.values()) else None


def enrich(hosts):
    """{host: info} for the public addresses among `hosts`, cache first."""
    _load()
    now = time.time()
    wanted = {host for host in hosts if owners.public(host)}
    todo = [host for host in wanted
            if host not in _cache or now - _cache[host][0] >=
            (TTL_S if _cache[host][1] else RETRY_S)]
    if todo:
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            for host, info in zip(todo, pool.map(_fetch, todo)):
                _cache[host] = (now, info)
        _save()
    return {host: _cache[host][1] for host in wanted
            if host in _cache and _cache[host][1]}
