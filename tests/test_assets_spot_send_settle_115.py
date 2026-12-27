"""RE-004 #3908: spotSend's body 0x2bfd360 run from #115 bytes to its return (balances after)."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-spot-send-settle"


def load():
    spec = importlib.util.spec_from_file_location("spot_send_settle_115", PKT / "emulate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SpotSendSettle115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.image, _blob = cls.mod.B.load()
        cls.body = cls.mod.make_body(cls.image)

    def run_case(self, state, token, amount, dest, sender=None):
        m = self.mod
        return m.run(self.body, m.STATES[state], token, amount, dest, sender or m.S)

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'cases.tsv', 'emulate.py', 'offline.log', 'states.tsv', 'summary.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_committed_rows_rederive(self):
        self.assertEqual(self.mod.main(["--verify"]), 0)

    def test_one_usdc_moves_and_accrues(self):
        result, after = self.run_case("base", "USDC", "1", self.mod.K)
        self.assertEqual(result, "tag:0x1a2")
        # sender 10 USDC (1 on hold) -> 9, hold kept; receiver 1; records -100 / +100 (0x2a8a8e0)
        self.assertEqual(after, "token=0:units=100000000:fee=0:mode=0\t900000000:100000000:0\t100000000:0:0\t-100\t100")

    def test_zero_amount_makes_both_rows(self):
        result, after = self.run_case("base", "PURR", "0", self.mod.K)
        self.assertEqual(result, "tag:0x1a2")
        self.assertEqual(after.split("\t")[1:3], ["0:0:0", "0:0:0"])

    def test_entry_ntl_kept_without_a_price(self):
        m = self.mod
        _, after = self.run_case("ntl", m.B.ABC_NAME, "5", m.K)
        self.assertEqual(after.split("\t")[1:3], ["0:0:1000", "507:0:5"])

    def test_fee_without_quote_tokens_is_0x105_and_changes_nothing(self):
        result, after = self.run_case("base", "USDC", "9", self.mod.N)
        self.assertEqual(result, "tag:0x105")
        self.assertEqual(after.split("\t")[1:], ["1000000000:100000000:0", "absent", "0", "None"])

    def test_small_tree_becomes_a_deque(self):
        """0x3ccabb0: a balance B-tree under 32 rows is rewritten as a VecDeque on write."""
        m = self.mod
        self.run_case("base", "USDC", "1", m.K)
        mem = self.body.m.memory
        entry = mem.read(m.EXCH + 0x3F8, 8)  # the sender is entry 0
        self.assertEqual(mem.bytes_at(entry + 0x58, 20), m.S)
        self.assertNotEqual(mem.read(entry, 8), m.B.I64_MIN)
        self.assertEqual([mem.read(entry + 8 * k, 8) for k in (0, 2, 3)], [3, 0, 3])  # cap, head, len

    def test_deque_and_tree_forms_agree(self):
        rows = [line.split("\t") for line in (PKT / "cases.tsv").read_text().splitlines()[1:]]

        def of(state):
            return {tuple(r[1:5]): r[5:] for r in rows if r[0] == state}

        for tree, deque, count in (("ntl", "ntl_deque", 17), ("three_users", "three_users_deque", 17)):
            self.assertEqual(len(of(deque)), count, deque)
            self.assertEqual(of(tree), of(deque), deque)
        base, deque = of("base"), of("deque")
        shared = [k for k in deque if k in base]
        self.assertEqual((len(deque), len(shared)), (17, 9))
        self.assertEqual({k: base[k] for k in shared}, {k: deque[k] for k in shared})

if __name__ == "__main__":
    unittest.main()
