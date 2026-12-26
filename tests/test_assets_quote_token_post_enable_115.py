"""RE-004 #3908: what spotDeploy's enableQuoteToken arm 0x2c52d30 does after the enable, from #115 bytes."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-quote-token-post-enable"


def load():
    spec = importlib.util.spec_from_file_location("quote_token_post_enable_115", PKT / "emulate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class QuoteTokenPostEnable115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        _img, cls.m, cls.state = cls.mod.setup()

    def case(self, native, quote, mode="add", reserves="q", price="p"):
        return self.mod.run_case(self.m, self.state, (native, quote, mode, reserves, price), 7)

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'emulate.py', 'verify.py', 'mutations.sh', 'reserves.tsv', 'cases.tsv', 'summary.json', 'offline.log'})
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_rows_rederive(self):
        self.assertEqual(self.mod.main(["--verify"]), 0)

    def test_registers_at_the_usdc_price_then_copies(self):
        # PURR (sz 0) / USDC (wei 8): 123456789 / 10^8 as a decimal of scale 8
        enabled, outcome, register, asked, after = self.case(1, 2)
        self.assertEqual((enabled, outcome, asked), ("1", "0x1a2", "0"))
        self.assertEqual(register, "1/2/000008000000000015cd5b0700000000/" + "00" * 20)
        self.assertEqual(after, "deque:5:13=0/0/4024000000000000/0/none/13/123456700/3fd0000000000000")

    def test_listed_pair_is_not_registered(self):
        # BQ lists pair 2 quoted in DQ: no registration; pair 2's value is replaced from pair 3
        enabled, outcome, register, asked, after = self.case(3, 5, mode="ok")
        self.assertEqual((outcome, register, asked), ("0x1a2", "-", "-"))
        self.assertEqual(after, "deque:4:2=0/0/4024000000000000/0/none/2/123456700/400a000000000000")

    def test_no_usdc_pair_registers_at_two(self):
        self.assertEqual(self.case(4, 2)[2:], ("4/2/00000000000000000200000000000000/" + "00" * 20, "-", "deque:4:-"))

    def test_registration_refusal_is_returned(self):
        got = self.case(1, 12, mode="0x152")
        self.assertEqual((got[1], got[4]), ("0x152", "deque:4:-"))

    def test_value_floor_and_quantity(self):
        self.assertIn("/4029000000000000/", self.case(1, 2, reserves="c12")[4])
        self.assertIn("/7ff8000000000001/", self.case(1, 2, reserves="cnan")[4])
        self.assertIn("/13/0/", self.case(1, 2, reserves="q99")[4])
        self.assertIn("/13/184467440737095500/", self.case(1, 2, reserves="qmax")[4])

    def test_small_tree_becomes_a_deque_on_insert(self):
        self.assertTrue(self.case(1, 2, reserves="tree")[4].startswith("deque:5:13="))
        self.assertTrue(self.case(1, 2, reserves="tree32")[4].startswith("tree:33:13="))
        self.assertEqual(self.case(6, 2, reserves="tree")[4], "tree:4:-")

    def test_panics(self):
        self.assertEqual(self.case(999, 2)[1], "panic:panic l1/src/spot_meta.rs:119:33")
        self.assertEqual(self.case(7, 2)[1], "panic:bounds l1/src/spot_meta.rs:590:25")
        self.assertEqual(self.case(8, 2)[1:4], ("panic:panic l1/src/spot_meta.rs:1055:9", "-", "7"))


if __name__ == "__main__":
    unittest.main()
