"""Offline checks for RE-015-node115-constants-cgu-unwind-identity (#3909)."""

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-constants-cgu-unwind-identity"
NODE = ROOT / "artifacts/node/115/hl-node"


def _verify():
    spec = importlib.util.spec_from_file_location("re015_cgu_unwind_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(NODE.exists(), "node #115 binary required")
class ConstantsCguUnwindIdentity115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = _verify()
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        cls.blob = (PACKET / "ours-unwind.bin").read_bytes()

    def test_committed_unwind_recheck(self):
        s = self.v.check_committed()
        self.assertEqual((s["fdes_rechecked"], s["cies_rechecked"]), (44, 2))
        self.assertEqual((s["cfa_equal"], s["cfa_equal_mod_trailing_nops"]), (43, 44))
        self.assertEqual(s["trailing_nop_differences"], ["0x1774dd0"])
        self.assertEqual((s["lsdas"], s["lsda_equal"], s["lsda_presence_mismatch"]), (19, 19, 0))
        self.assertEqual(s["cies_equal_outside_personality"], 2)

    def test_padding_difference_is_only_trailing_nops(self):
        r = next(x for x in self.rec["fdes"] if x["node_va"] == "0x1774dd0")
        self.assertEqual(r["trailing_nop_bytes"], [6, 2])

    def test_flipped_lsda_byte_is_rejected(self):
        r = next(x for x in self.rec["fdes"] if isinstance(x.get("lsda"), dict))
        bad = bytearray(self.blob)
        bad[r["lsda"]["offset"] + 3] ^= 1
        with self.assertRaises(AssertionError):
            self.v.check_committed(self.rec, bytes(bad))

    def test_flipped_cfa_byte_is_rejected(self):
        r = self.rec["fdes"][0]
        bad = bytearray(self.blob)
        bad[r["cfa_offset"]] ^= 0x40
        with self.assertRaises(AssertionError):
            self.v.check_committed(self.rec, bytes(bad))


if __name__ == "__main__":
    unittest.main()
