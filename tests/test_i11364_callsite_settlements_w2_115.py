"""Offline unit tests for RE-002-i11364-callsite-settlements-w2 (node #115)."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11364-callsite-settlements-w2"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc
import unwind_registry as ur


def _load_verifier():
    spec = importlib.util.spec_from_file_location("callsite_settlements_w2_verify", PKT / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestCallsiteSettlementsW2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = uc.load_target()
        cls.mod = _load_verifier()
        cls.rows = cls.mod.load_tsv(PKT / "results.tsv")

    def test_manifest_and_rows_match_node115(self):
        self.mod.verify_manifest()
        self.mod.verify_rows(self.target, self.rows)
        self.assertEqual(len(self.rows), 3)
        self.assertEqual({r["start"] for r in self.rows}, {"0x18de720", "0x3f303b0", "0x5a4e770"})
        for r in self.rows:
            self.assertEqual(r["result"], "equal")

    def test_summary_consistent(self):
        s = json.loads((PKT / "summary.json").read_text())
        self.assertEqual(s["target_sha256"], uc.SHA256)
        self.assertEqual(s["settled_count"], 3)
        self.assertEqual(s["settled_code_bytes"], 6235 + 127 + 132)
        self.assertEqual(len(s["remaining_open_diagnostics"]), 3)

    def test_negative_controls(self):
        self.mod.run_self_test(self.target, self.rows)

    def test_imported_into_unwind_registry(self):
        merged = ur.import_ledgers(self.target, ROOT)
        for va in (0x18de720, 0x3f303b0, 0x5a4e770):
            self.assertIn(va, merged)
            self.assertEqual(merged[va]["result"], "equal")
            self.assertEqual(merged[va]["record"], ur.frame_digest(self.target.frame(va)))


if __name__ == "__main__":
    unittest.main()
