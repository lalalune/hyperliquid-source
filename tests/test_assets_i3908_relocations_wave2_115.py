"""Verification and negative controls for RE-004-i3908-assets-relocations-wave2 (Issue #3908)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from window_coverage import unqualified  # noqa: E402
from replaced_rows import earlier_registry  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3908-assets-relocations-wave2"


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("assets_i3908_relocs_wave2", PACKET / "rebuild.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to load rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AssetsI3908RelocationsWave2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_rebuild()
        cls.reg_path = ROOT / "research/byte-windows.json"
        cls.inputs_doc = json.loads((PACKET / "inputs.json").read_text(encoding="utf-8"))
        cls.comp_doc = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        cls.placed = (PACKET / "placed.bin").read_bytes()
        cls.rejected = (PACKET / "rejected.bin").read_bytes()

    def test_manifest_sha256_integrity(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 7)
        for line in lines:
            want, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"MANIFEST mismatch for {rel}")

    def test_deterministic_zero_peeking_rebuild_and_controls(self) -> None:
        placed, rejected, comp, _delta, _inputs = self.mod.run_placement(
            ROOT, self.reg_path, inputs_doc=self.inputs_doc, write_inputs=False
        )
        self.assertEqual(placed, self.placed)
        self.assertEqual(rejected, self.rejected)
        self.assertEqual(comp, self.comp_doc)
        s = comp["summary"]
        c = comp["controls"]
        self.assertEqual(s["upgraded_windows"], 37)
        self.assertEqual(s["upgraded_bytes"], 16078)
        self.assertEqual(s["relocations_proposed"], 113)
        self.assertEqual(s["relocations_accepted"], 113)
        self.assertEqual(s["relocations_rejected"], 0)
        self.assertEqual(s["raw_equal_gain_bytes"], 431)
        self.assertEqual(c["shift_plus8_tested"], 113)
        self.assertEqual(c["shift_plus8_rejected"], 113)
        self.assertEqual(c["bitflip_tested"], 37)
        self.assertEqual(c["bitflip_rejected"], 37)
        self.assertEqual(c["reversibility_verified"], 37)

    def test_disjoint_from_wave1_and_staged_coverage(self) -> None:
        wave1 = json.loads((ROOT / "research/work-items/RE-004-i3908-assets-relocations/comparison.json").read_text(encoding="utf-8"))
        wave1_ids = {r.get("id") or r.get("window_id") for r in wave1.get("records", [])}
        wave2_ids = {r["id"] for r in self.comp_doc["records"]}
        self.assertEqual(wave1_ids & wave2_ids, set())

        # Later packets have placed the remaining operands; staged over their rows, these would lose bytes.
        with earlier_registry(ROOT, PACKET.name) as earlier:
            _placed, _rejected, _comp, delta, _inputs = self.mod.run_placement(
                ROOT, earlier, inputs_doc=self.inputs_doc, write_inputs=False
            )
            res = self.mod.staged_coverage_check(ROOT, earlier, delta)
        base, staged = res["base"], res["staged"]
        self.assertEqual(staged["windows"], base["windows"])
        self.assertEqual(staged["bytes"], base["bytes"])
        # Assets also holds other packets' recorded near misses. Placing these
        # relocations must not add one, and every window placed here is qualified.
        self.assertEqual(staged["relocation_qualified_windows"], base["relocation_qualified_windows"])
        self.assertEqual({w["id"] for w in delta["windows"]}, wave2_ids)
        registry = self.mod.bp.load_registry(ROOT)
        self.assertEqual(unqualified(ROOT, registry, delta["windows"], delta["evidence_sha256"]), [])
        self.assertGreaterEqual(staged["raw_equal_bytes"], base["raw_equal_bytes"])


if __name__ == "__main__":
    unittest.main()
