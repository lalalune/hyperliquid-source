"""RE-004 #3908: the spot pair registration 0x2c53850, from #115 bytes."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-spot-pair-registration"


class SpotPairRegistration115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("spot_pair_registration_115", PKT / "emulate.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.machine = cls.mod.setup()

    def case(self, base, quote, sender="U", universe="three", auction="open", wallet="rich", entry="spot", price="-"):
        op = (entry, base, quote, sender, universe, "some", auction, "third", wallet, "empty", price)
        return dict(zip(self.mod.HEADER[12:], self.mod.run_case(*self.machine, op, 0)))

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'cases.tsv', 'emulate.py', 'mutations.sh', 'offline.log', 'states.tsv', 'summary.json', 'verify.py'})
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_rows_rederive(self):
        self.assertEqual(self.mod.main(["--verify"]), 0)

    def test_first_pair_is_the_deployers_and_free(self):
        got = self.case(3, 0)
        self.assertEqual((got["outcome"], got["new_pairs"], got["listed"], got["new_books"]), ("0x1a2", "3/0", "3+3", "3@100000000"))
        self.assertEqual((got["auction_after"], got["event"]), ("0/777", "-"))
        self.assertEqual(self.case(3, 0, sender="V")["outcome"], "0xef")

    def test_a_second_pair_is_anyones_at_the_auction_price(self):
        for sender in "UV":                     # AQ's deployer is U
            got = self.case(2, 8, sender=sender)
            self.assertEqual((got["outcome"], got["auction_after"], got["fees_after"]), ("0x1a2", "1/366666", "0=366666"))
        self.assertEqual(self.case(2, 8, auction="paid")["outcome"], "0x18c")

    def test_a_refused_price_takes_the_pair_back(self):
        got = self.case(3, 0, entry="direct", price="1e-9")
        self.assertEqual((got["outcome"], got["new_pairs"], got["listed"], got["new_books"]), ("0x152", "-", "-", "-"))

    def test_a_failed_payment_keeps_the_pair(self):
        got = self.case(2, 8, auction="past_free")
        self.assertEqual((got["outcome"], got["new_pairs"], got["listed"]), ("0x18f", "2/8", "2+3"))
        self.assertEqual(got["new_books"], "3@10000000000000000")


if __name__ == "__main__":
    unittest.main()
