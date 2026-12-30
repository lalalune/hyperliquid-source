"""Verification tests for RE-006-i3915-orderbook-relocations-raw-equal (node #115, Issue #3915)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-006-i3915-orderbook-relocations-raw-equal"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("ob_reloc_rebuild", PACKET_DIR / "rebuild.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestOrderbookRelocationsRawEqual115(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_rebuild()
        cls.placed, cls.rejected, cls.comp, cls.delta = cls.mod.run_placement(
            ROOT, ROOT / "research/byte-windows.json"
        )
        cls.comp_bytes = (json.dumps(cls.comp, indent=2) + "\n").encode("utf-8")

    def test_manifest_digests_and_no_runtime_version_drift(self) -> None:
        manifest = (PACKET_DIR / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(manifest), 5)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-i3915-orderbook-relocations-raw-equal/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        for line in manifest:
            expected_hex, rel = line.split(None, 1)
            actual_hex = hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest()
            self.assertEqual(actual_hex, expected_hex, f"MANIFEST mismatch for {rel}")
        env = self.comp["environment"]
        self.assertNotIn("python_version", env)
        self.assertNotIn("capstone_version", env)

    def test_deterministic_rebuild_matches_committed_artifacts(self) -> None:
        self.assertEqual(self.placed, (PACKET_DIR / "placed.bin").read_bytes())
        self.assertEqual(self.rejected, (PACKET_DIR / "rejected.bin").read_bytes())
        committed = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        for key in ("schema_version", "work_item", "issue", "component", "target", "environment", "summary", "placed_bin_sha256", "placed_bin_bytes", "rejected_bin_sha256", "rejected_bin_bytes", "records"):
            self.assertEqual(self.comp[key], committed[key], f"comparison.json[{key!r}] mismatch")

    def test_summary_invariants_and_negative_controls(self) -> None:
        self.assertEqual(self.comp["target"]["sha256"], TARGET_SHA256)
        s = self.comp["summary"]
        self.assertGreaterEqual(s["upgraded_windows"], 260)
        self.assertGreaterEqual(s["full_raw_equal_windows"], 135)
        self.assertGreaterEqual(s["accepted_relocations"], 830)
        self.assertEqual(s["accepted_relocations"] + s["rejected_relocations"], s["proposed_relocations"])
        self.assertGreaterEqual(s["raw_equal_byte_gain"], 3200)
        nc = s["negative_controls"]
        self.assertEqual(nc["plus8_shift_failed"], nc["plus8_shift_tested"])
        self.assertEqual(nc["plus8_shift_tested"], s["accepted_relocations"])
        self.assertEqual(nc["one_bit_flip_failed"], s["upgraded_windows"])
        self.assertEqual(nc["reversibility_verified"], s["upgraded_windows"])

    def test_staged_delta_passes_byte_progress_load_coverage(self) -> None:
        comps_doc = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))
        comps = comps_doc["components"]
        reg = bp.load_registry(ROOT)
        staged_reg = {k: v for k, v in reg.items() if k not in ("windows", "evidence_sha256", "shards")}
        staged_reg["windows"] = list(self.delta["windows"])
        ev_map = dict(self.delta["evidence_sha256"])
        ev_map["research/work-items/RE-006-i3915-orderbook-relocations-raw-equal/comparison.json"] = hashlib.sha256(
            (PACKET_DIR / "comparison.json").read_bytes()
        ).hexdigest()
        for w in self.delta["windows"]:
            pc = w.get("prior_candidate")
            if isinstance(pc, dict):
                ep = pc.get("evidence")
                if ep and ep in reg["evidence_sha256"]:
                    ev_map[ep] = reg["evidence_sha256"][ep]
                src = pc.get("source")
                if isinstance(src, dict) and src.get("path") in reg["evidence_sha256"]:
                    ev_map[src["path"]] = reg["evidence_sha256"][src["path"]]
                rel = pc.get("relocations")
                if isinstance(rel, dict) and rel.get("path") in reg["evidence_sha256"]:
                    ev_map[rel["path"]] = reg["evidence_sha256"][rel["path"]]
        staged_reg["evidence_sha256"] = ev_map
        work_dir = ROOT / "work"
        work_dir.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work_dir) as td:
            p = Path(td) / "staged-byte-windows.json"
            p.write_text(json.dumps(staged_reg), encoding="utf-8")
            cov = bp.load_coverage(ROOT, p.relative_to(ROOT).as_posix(), comps)
        ob = cov["components"]["orderbook"] if "components" in cov else cov["by_component"]["orderbook"]
        self.assertGreaterEqual(ob["raw_equal_bytes"], 20_255)


if __name__ == "__main__":
    unittest.main()
