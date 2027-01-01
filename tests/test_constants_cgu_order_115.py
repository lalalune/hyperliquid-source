"""Offline checks for RE-015-node115-constants-cgu-order (#3909)."""

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-constants-cgu-order"
NODE = ROOT / "artifacts/node/115/hl-node"


def _verify():
    spec = importlib.util.spec_from_file_location("re015_cgu_order_verify", PACKET / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(NODE.exists(), "node #115 binary required")
class ConstantsCguOrder115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = _verify()
        cls.rec = json.loads((PACKET / "records.json").read_text())

    def test_committed_order_recheck(self):
        s = self.v.check_committed()
        self.assertEqual((s["cgu_fdes"], s["cgu_fdes_paired"]), (40, 40))
        self.assertEqual(s["segments_sorted"], "3/3")
        self.assertEqual([x["functions"] for x in s["segments"]], [13, 14, 13])
        self.assertEqual(s["inversions_excluding_shared"], 0)
        self.assertEqual(s["own_in_node_order"], "36/36")
        self.assertEqual(s["shared_unplaced"], 4)

    def test_positional_order_reproduced(self):
        s = self.v.check_committed()
        self.assertEqual(s["positional_equal"], "40/40")
        self.assertEqual(s["intra_cgu_refs_consistent"], "85/85")
        self.assertEqual((s["relative_offsets_equal"], s["padding_gaps_equal"]), ("40/40", "39/39"))
        self.assertEqual(s["padding_bytes"] + 23050, 0x1778AD7 - 0x1772F80)
        self.assertEqual(self.rec["positional"]["harness_fdes_in_region"], 40)

    def test_positional_swap_is_rejected(self):
        rec = json.loads(json.dumps(self.rec, sort_keys=True))
        rows = rec["positional"]["rows"]
        rows[3]["our_va"], rows[4]["our_va"] = rows[4]["our_va"], rows[3]["our_va"]
        with self.assertRaises(AssertionError):
            self.v.check_committed(rec)

    def test_identity_kept(self):
        i = self.rec["identity"]
        self.assertEqual(i["cgu_fdes_relocation_qualified"], "40/40")
        self.assertEqual((i["data_bytes"], i["data_mismatches"]), (3984, 0))
        self.assertEqual(i["location_records_node_path_differs"], 0)
        self.assertTrue(i["code_one_to_one"])

    def test_constrained_symbols(self):
        sym = dict((r["node_va"], self.v.key(r["our_symbol"])) for r in self.rec["rows"])
        self.assertTrue(sym["0x1774e40"].startswith("_ZN54_$LT$strum..ParseError"))
        self.assertEqual(sym["0x17785f0"], "_ZN4core3ops8function6FnOnce9call_once")
        self.assertTrue(sym["0x17782e0"] < sym["0x17783e0"] < sym["0x1778590"])

    def test_swapped_symbols_are_rejected(self):
        rec = json.loads(json.dumps(self.rec, sort_keys=True))
        rows = rec["rows"]
        rows[1]["our_symbol"], rows[2]["our_symbol"] = rows[2]["our_symbol"], rows[1]["our_symbol"]
        with self.assertRaises(AssertionError):
            self.v.check_committed(rec)

    def test_foreign_node_address_is_rejected(self):
        rec = json.loads(json.dumps(self.rec, sort_keys=True))
        rec["rows"][0]["node_va"] = "0x1772f84"
        with self.assertRaises(AssertionError):
            self.v.check_committed(rec)

    def test_harness_pins_strum_0262(self):
        lock = (PACKET / "harness/Cargo.lock").read_text()
        self.assertIn('name = "strum_macros"\nversion = "0.26.2"', lock)


if __name__ == "__main__":
    unittest.main()
