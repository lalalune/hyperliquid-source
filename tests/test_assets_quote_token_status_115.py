"""RE-004 #3908: the writers of quote_token_to_status (0x3c497c0, 0x2c53550), run from #115 bytes."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-quote-token-status"


def load():
    spec = importlib.util.spec_from_file_location("quote_token_status_115", PKT / "emulate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class QuoteTokenStatus115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        _img, cls.m, cls.state = cls.mod.setup()

    def case(self, st, op):
        return self.mod.run_case(self.m, self.state, st, op, 7)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-quote-token-status/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'cases.tsv', 'emulate.py', 'mutations.sh', 'offline.log', 'states.tsv', 'summary.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_rows_rederive(self):
        self.assertEqual(self.mod.main(["--verify"]), 0)

    def test_enable_writes_status_zero_and_keeps_the_first_value(self):
        got = self.case(("q_off", "deque", "s_has2", "deque"), ("enable", 2, 1))
        self.assertEqual(got[:5], ("0x1a2", "deque", "2=0", "deque", "2=404142434445464748494a4b"))

    def test_a_disabled_token_needs_the_override(self):
        got = self.case(("q_off", "tree", "s_empty", "deque"), ("enable", 2, 0))
        self.assertEqual(got[0], "0xee:quote token not allowed")

    def test_refusals_in_order(self):
        st = ("q_empty", "deque", "s_empty", "deque")
        self.assertEqual(self.case(st, ("enable", 9, 0))[0], "0x101")     # wei decimals 6
        self.assertEqual(self.case(st, ("enable", 4, 0))[0], "0x101")     # no USDC pair
        self.assertEqual(self.case(st, ("enable", 5, 0))[0], "0xee:quote token deployer trading fee is not zero")
        self.assertEqual(self.case(st, ("enable", 7, 0))[0], "panic:bounds l1/src/spot_meta.rs:590:25")
        self.assertEqual(self.case(st, ("enable", 10, 0))[0], "panic:panic l1/src/spot_meta.rs:119:33")

    def test_disable(self):
        st = ("q_mix", "deque", "s_empty", "deque")
        self.assertEqual(self.case(st, ("disable", 0, 0))[0], "0x101")
        self.assertEqual(self.case(st, ("disable", 2, 0))[0], "0xee:quote token is not currently enabled")
        self.assertEqual(self.case(st, ("disable", 3, 0))[:3], ("0x1a2", "deque", "2=1,3=1,8=0"))
        got = self.case(("q_on", "deque", "s_empty", "deque"), ("disable", 2, 0))
        self.assertEqual(got[:3], ("stop:pairs=2,4", "deque", "2=1"))

    def test_sixty_four_rows_become_a_tree(self):
        got = self.case(("q_big", "deque", "s_empty", "deque"), ("enable", 3, 0))
        self.assertEqual(got[1], "tree1")
        self.assertEqual(len(got[2].split(",")), 65)


if __name__ == "__main__":
    unittest.main()
