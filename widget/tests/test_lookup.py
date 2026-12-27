import json, os, sys, tempfile, time, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gnome"))
import lookup

GOOD = {"asn": 15169, "name": "GOOGLE", "country": "US",
        "city": "Mountain View", "ptr": "dns.google"}
V6 = "2001:4860:4860::8888"


class LookupTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.store = os.path.join(self.folder.name, "lookups.json")
        lookup._cache.clear()
        lookup._loaded = True  # tests prime the cache directly; no disk load
        lookup._store_override = self.store
        self.addCleanup(setattr, lookup, "_store_override", None)
        self.addCleanup(lookup._cache.clear)

    def test_only_public_hosts_are_fetched_once_and_cached(self):
        calls = []
        with mock.patch.object(lookup, "_fetch", lambda host: calls.append(host) or GOOD):
            hosts = ["8.8.8.8", "10.0.0.1", V6, "not-an-ip"]
            first = lookup.enrich(hosts)
            second = lookup.enrich(hosts)
        self.assertEqual(first, {"8.8.8.8": GOOD, V6: GOOD})
        self.assertEqual(second, first)
        self.assertEqual(set(calls), {"8.8.8.8", V6})  # private and junk never fetched
        self.assertTrue(os.path.isfile(self.store))

    def test_a_cached_answer_survives_a_restart(self):
        with mock.patch.object(lookup, "_fetch", lambda host: GOOD):
            lookup.enrich(["8.8.8.8"])
        lookup._cache.clear()
        lookup._loaded = False  # next call reads the store from disk
        with mock.patch.object(lookup, "_fetch") as fetch:
            self.assertEqual(lookup.enrich(["8.8.8.8"]), {"8.8.8.8": GOOD})
        fetch.assert_not_called()

    def test_failures_are_retried_after_an_hour_not_before(self):
        with mock.patch.object(lookup, "_fetch", lambda host: None):
            self.assertEqual(lookup.enrich(["8.8.8.8"]), {})
            lookup.enrich(["8.8.8.8"])  # cached failure: no second request
        stamp = lookup._cache["8.8.8.8"][0]
        lookup._cache["8.8.8.8"] = (stamp - lookup.RETRY_S - 1, None)
        calls = []
        with mock.patch.object(lookup, "_fetch", lambda host: calls.append(host) or GOOD):
            self.assertEqual(lookup.enrich(["8.8.8.8"]), {"8.8.8.8": GOOD})
        self.assertEqual(calls, ["8.8.8.8"])

    def test_the_opt_in_is_off_by_default_and_round_trips(self):
        with tempfile.TemporaryDirectory() as config, \
                mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": config}):
            self.assertFalse(lookup.enrich_enabled())
            lookup.set_enrich_enabled(True)
            self.assertTrue(lookup.enrich_enabled())
            lookup.set_enrich_enabled(False)
            self.assertFalse(lookup.enrich_enabled())


if __name__ == "__main__":
    unittest.main()
