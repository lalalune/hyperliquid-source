"""Offline checks for RE-015-node115-constants-denominator (#3909).

The audited constants window set is recomputed from the node #115 ELF and the committed pins; every
negative control mutates one input of the audit and must change its verdict.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-constants-denominator"
NODE = ROOT / "artifacts/node/115/hl-node"


def _audit():
    spec = importlib.util.spec_from_file_location("re015_constants_denominator_audit", PACKET / "audit.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(NODE.exists(), "node #115 binary required")
class ConstantsDenominator115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = _audit()
        cls.img = cls.a.Img()
        cls.store = json.loads((PACKET / "windows.json").read_text())
        cls.rec = json.loads((PACKET / "records.json").read_text())

    def run_audit(self, pins=None):
        return self.a.compute(self.img, pins if pins is not None else self.store["windows"],
                              self.store["component_snapshot"])

    def test_records_reproduce_byte_for_byte(self):
        blob = (json.dumps(self.run_audit(), indent=1) + "\n").encode()
        self.assertEqual(blob, (PACKET / "records.json").read_bytes())

    def test_window_set_is_exact_and_disjoint(self):
        ws = self.rec["window_set"]
        self.assertEqual((ws["windows"], ws["bytes"], ws["distinct_extents"]), (74, 46521, 74))
        self.assertEqual((ws["first_party"], ws["first_party_bytes"]), (47, 36372))
        self.assertEqual((ws["first_party_raw_equal"], ws["first_party_normalized_only"]), (43, 4))
        self.assertEqual((ws["dependency_lane"], ws["dependency_lane_bytes"], ws["dependency_lane_raw_equal"]), (27, 10149, 27))
        self.assertEqual((ws["raw_equal"], ws["normalized_only"]), (70, 4))
        self.assertEqual(ws["normalized_only_ids"], ["0x14be160", "0x14be630", "0x14c2880", "0x154aa00"])
        for k in ("not_complete_fde", "body_hash_mismatch", "duplicate_extents", "overlaps"):
            self.assertEqual(ws[k], [], k)
        self.assertTrue(ws["all_relocation_qualified"])

    def test_cgu_has_no_unaccounted_fde(self):
        c = self.rec["cgu"]
        self.assertEqual((c["node_fdes_in_span"], c["inventory_plus_chain_fmt"], c["in_window_set"]), (40, 41, 39))
        self.assertTrue(c["inventory_equals_node_fdes"])
        self.assertEqual(c["foundation_lane"], ["0x1775ee0", "0x1776c20"])
        self.assertEqual(c["unaccounted"], [])

    def test_own_anchor_fdes_are_all_accounted(self):
        o = self.rec["own_anchor_census"]
        self.assertEqual((o["own_anchor_fdes"], o["in_window_set"]), (9, 8))
        self.assertEqual(o["disposed"], ["0x2e11b00"])
        self.assertEqual(o["unaccounted"], [])

    def test_dispositions(self):
        d = {r["start"]: r for r in self.rec["dispositions"]}
        mon = d["0x2e11b00"]
        self.assertEqual(mon["aws_name_rs_213_29_sites"], ["0x2e13a24", "0x2e13a3f"])
        self.assertEqual(mon["own_anchor_operands"], {"relro_cgu": 2, "rodata_cgu": 2})
        self.assertEqual(mon["direct_calls_into_window_set"], [])
        for va in ("0x2c7ee90", "0x2c7f100"):
            self.assertEqual(d[va]["own_anchor_operands"], {}, va)
            self.assertEqual(d[va]["static_config_operands"], 1, va)
            self.assertEqual(d[va]["direct_calls_into_window_set"], [], va)
        self.assertEqual(d["0x5a6dd30"]["own_anchor_operands"], {"cgu_got": 1})

    def test_no_unregistered_same_destination_twin(self):
        t = self.rec["masked_twins"]
        self.assertEqual(t["windows_scanned"], 71)
        self.assertEqual(t["unregistered_same_destination_twins"], [])
        self.assertEqual(len(t["unregistered_twin_pairs"]), 27)

    def test_progress_json_matches_records(self):
        row = json.loads((ROOT / "research/progress.json").read_text())["components"]["constants"]
        ws = self.rec["window_set"]
        # Progress counts track first-party windows only (see test_constants_cgu_attribution_115.py).
        self.assertEqual(row["total_function_windows"], ws["first_party"])
        self.assertEqual(row["raw_equal_bodies"], ws["first_party_raw_equal"])
        self.assertEqual(row["normalized_only_bodies"], ws["first_party_normalized_only"])
        self.assertFalse(row["gates"]["identity"])
        self.assertIn("research/work-items/RE-015-node115-constants-denominator/records.json", row["evidence"])

    # ---- negative controls -------------------------------------------------------------------
    def test_control_dropping_a_cgu_window_is_detected(self):
        pins = [w for w in self.store["windows"] if w["start"] != 0x1774100]
        out = self.run_audit(pins)
        self.assertIn("0x1774100", out["cgu"]["unaccounted"])

    def test_control_corrupted_body_hash_is_detected(self):
        pins = copy.deepcopy(self.store["windows"])
        pins[0]["target_body_sha256"] = "0" * 64
        self.assertEqual(self.run_audit(pins)["window_set"]["body_hash_mismatch"], [pins[0]["id"]])

    def test_control_shifted_extent_is_not_an_fde(self):
        pins = copy.deepcopy(self.store["windows"])
        pins[3]["end"] -= 1
        self.assertEqual(self.run_audit(pins)["window_set"]["not_complete_fde"], [hex(pins[3]["start"])])

    def test_control_dropping_own_anchor_window_is_detected(self):
        pins = [w for w in self.store["windows"] if w["start"] != 0x14BF120]
        self.assertEqual(self.run_audit(pins)["own_anchor_census"]["unaccounted"], ["0x14bf120"])

    def test_control_duplicate_window_is_detected(self):
        pins = copy.deepcopy(self.store["windows"]) + [copy.deepcopy(self.store["windows"][5])]
        self.assertEqual(len(self.run_audit(pins)["window_set"]["duplicate_extents"]), 1)

    def test_control_disposal_of_a_registered_window_would_leave_census_gap(self):
        saved = dict(self.a.DISPOSED)
        try:
            self.a.DISPOSED.pop(0x2E11B00)
            self.assertEqual(self.run_audit()["own_anchor_census"]["unaccounted"], ["0x2e11b00"])
        finally:
            self.a.DISPOSED.clear()
            self.a.DISPOSED.update(saved)


if __name__ == "__main__":
    unittest.main()
