import gzip, os, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gnome"))
import owners

ROWS = ("8.8.8.0\t8.8.8.255\t15169\tUS\tEXAMPLE-V4\n"
        "9.0.0.0\t9.0.0.255\t0\tNone\tNot routed\n"
        "broken line\n"
        "2001:4860::\t2001:4860:ffff:ffff:ffff:ffff:ffff:ffff\t15169\tUS\tEXAMPLE-V6\n")


class OwnersTest(unittest.TestCase):
    def test_public_addresses_are_named_and_others_are_not(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "db.tsv")
            with open(path, "w") as out:
                out.write(ROWS)
            hosts = ["8.8.8.8", "8.8.9.1", "9.0.0.1", "10.0.0.1", "2001:4860:4860::8888", "junk"]
            expected = {"8.8.8.8": "EXAMPLE-V4 (US)", "2001:4860:4860::8888": "EXAMPLE-V6 (US)"}
            self.assertEqual(owners.lookup(hosts, path), expected)
            # A second call answers from the cache.
            self.assertEqual(owners.lookup(hosts, path), expected)

    def test_a_damaged_database_names_nothing_and_does_not_raise(self):
        packed = bytearray(gzip.compress(ROWS.encode() * 200))
        packed[12:40] = b"\xff" * 28
        damaged = {"corrupt.tsv.gz": bytes(packed), "cut.tsv.gz": gzip.compress(ROWS.encode())[:20],
                   "binary.tsv": b"a\0\tb\0\t1\tUS\tX\n"}
        with tempfile.TemporaryDirectory() as folder:
            for name, content in damaged.items():
                path = os.path.join(folder, name)
                with open(path, "wb") as out:
                    out.write(content)
                with self.subTest(name):
                    self.assertEqual(owners.lookup(["8.8.4.4"], path), {})

    def test_endpoints_are_reduced_to_their_address(self):
        self.assertEqual(owners.host_of("8.8.8.8:443"), "8.8.8.8")
        self.assertEqual(owners.host_of("[2001:4860::1]:443"), "2001:4860::1")
        self.assertEqual(owners.host_of("[::ffff:8.8.8.8]:443"), "8.8.8.8")


if __name__ == "__main__":
    unittest.main()
