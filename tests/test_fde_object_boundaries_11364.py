"""RE-002 #11364 / #11362: tests for the 457 end-of-object-padded FDE boundaries packet."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-fde-object-boundaries"

SPEC = importlib.util.spec_from_file_location("fde_object_boundaries_11364", PACKET / "boundaries.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class FdeObjectBoundaries11364(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = mod.unwind.load_target()
        cls.catalogue_sha, cls.owners = mod.load_catalogue_owners()
        cls.boundaries = mod.parse_tsv((PACKET / "boundaries.tsv").read_text(), mod.BOUNDARY_COLS)
        cls.spans = mod.parse_tsv((PACKET / "spans.tsv").read_text(), mod.SPAN_COLS)
        cls.summary = json.loads((PACKET / "summary.json").read_text())

    def test_committed_boundaries_and_spans_match_binary(self):
        _, want_sum = mod.verify_tables(
            self.target, self.boundaries, self.spans, self.summary, self.catalogue_sha, self.owners
        )
        self.assertEqual(len(self.boundaries), 457)
        self.assertEqual(len(self.spans), 457)
        self.assertEqual(sum(int(r["fdes"]) for r in self.spans), 135313)
        for cie_info in want_sum["by_cie"].values():
            self.assertEqual(cie_info["padded_eh_order_vs_text_out_of_order"], 0)
        self.assertTrue(want_sum["eh_frame_hdr"]["equal"])

    def test_negative_controls_all_rejected(self):
        results = mod.run_controls(
            self.target, self.boundaries, self.spans, self.summary, self.catalogue_sha, self.owners
        )
        self.assertEqual(len(results), 6)
        for name, outcome in results:
            self.assertEqual(outcome, "rejected", f"negative control accepted: {name}")

    def test_compiler_rule_record_consistent(self):
        comp = json.loads((PACKET / "compiler_rule.json").read_text())
        self.assertGreater(comp["llvm_sysroot"]["padded_last"], 0)
        self.assertEqual(comp["llvm_sysroot"]["padded_elsewhere"], 0)
        self.assertGreater(comp["gcc_synthetic_c_cpp"]["padded_last"], 0)
        self.assertEqual(comp["gcc_synthetic_c_cpp"]["padded_elsewhere"], 0)


if __name__ == "__main__":
    unittest.main()
