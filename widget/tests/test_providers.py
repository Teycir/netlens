import json, os, sys, tempfile, time, unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gnome"))
import providers

FIXTURES = {
    "tor-exit-addresses.txt": "ExitNode AA\nPublished x\nExitAddress 1.2.3.4 2026-01-01\n",
    "aws-ip-ranges.json": json.dumps({
        "prefixes": [{"ip_prefix": "9.9.9.0/24", "region": "us-east-1", "service": "EC2"}],
        "ipv6_prefixes": [{"ipv6_prefix": "2001:4860::/32", "region": "eu-west-1", "service": "S3"}]}),
    "gcp-cloud.json": json.dumps({"prefixes": [
        {"ipv4Prefix": "8.8.4.0/24", "scope": "us-central1"},
        {"ipv4Prefix": "8.8.8.0/24", "scope": "google.com"}]}),
    "digitalocean-geo.csv": "5.6.7.0/24,NL,NL-NH,Amsterdam,1011\n",
    "cloudflare-ips-v4.txt": "203.0.113.0/24\n",  # TEST-NET, never matched
    "cloudflare-ips-v6.txt": "2001:db8:2::/48\n",
}


class ProvidersTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.dir = os.path.join(self.folder.name, "providers")
        os.makedirs(self.dir)
        for name, content in FIXTURES.items():
            with open(os.path.join(self.dir, name), "w") as f:
                f.write(content)
        providers._dir_override = self.dir
        providers._ensured.clear()
        providers._loaded = False
        providers._nets = {}
        self.addCleanup(setattr, providers, "_dir_override", None)
        self.addCleanup(providers._ensured.clear)

    def test_each_source_names_its_prefixes(self):
        found = providers.lookup(["9.9.9.9", "8.8.4.4", "8.8.8.8", "1.2.3.4",
                                  "5.6.7.7", "2001:4860:4860::8888", "10.0.0.1", "junk"])
        self.assertEqual(found["9.9.9.9"], "AWS us-east-1 EC2")
        self.assertEqual(found["8.8.4.4"], "GCP us-central1")
        self.assertEqual(found["8.8.8.8"], "GCP")
        self.assertEqual(found["1.2.3.4"], "Tor exit node")
        self.assertEqual(found["5.6.7.7"], "DigitalOcean · Amsterdam")
        self.assertEqual(found["2001:4860:4860::8888"], "AWS eu-west-1 S3")
        self.assertNotIn("10.0.0.1", found)
        self.assertNotIn("junk", found)

    def test_tor_wins_over_a_cloud_label_for_the_same_address(self):
        path = os.path.join(self.dir, "aws-ip-ranges.json")
        with open(path, "w") as f:
            f.write(json.dumps({"prefixes": [{"ip_prefix": "1.2.3.0/24",
                                               "region": "us-east-1", "service": "EC2"}]}))
        providers._ensured.clear()
        providers._loaded = False
        providers._nets = {}
        self.assertEqual(providers.lookup(["1.2.3.4"]), {"1.2.3.4": "Tor exit node"})

    def test_a_stale_list_is_refreshed_and_a_missing_one_is_skipped(self):
        os.remove(os.path.join(self.dir, "gcp-cloud.json"))
        old = time.time() - providers.TTL_S - 1
        os.utime(os.path.join(self.dir, "aws-ip-ranges.json"), (old, old))
        calls = []
        with mock.patch.object(providers, "_download",
                               lambda spec: calls.append(spec["name"])):
            found = providers.lookup(["9.9.9.9"])
        self.assertIn("aws", calls)
        self.assertIn("gcp", calls)
        # The stale AWS file is still there, so its labels still apply.
        self.assertEqual(found, {"9.9.9.9": "AWS us-east-1 EC2"})

    def test_damaged_lists_do_not_raise(self):
        for name in ("aws-ip-ranges.json", "gcp-cloud.json"):
            with open(os.path.join(self.dir, name), "w") as f:
                f.write("not json {")
        providers._ensured.clear()
        providers._loaded = False
        providers._nets = {}
        self.assertEqual(providers.lookup(["9.9.9.9"]), {})


if __name__ == "__main__":
    unittest.main()
