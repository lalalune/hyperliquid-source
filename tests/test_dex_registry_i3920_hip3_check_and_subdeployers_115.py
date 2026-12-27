"""Offline verification and negative controls for RE-001-i3920-hip3-check-and-subdeployers (issue #3920)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-i3920-hip3-check-and-subdeployers"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("i3920_hip3_subdep_rebuild", PACKET / "rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_registry(root):
    sys.path.insert(0, str(root / "tools"))
    import byte_progress as _bp
    return _bp.load_registry(root)


class DexRegistryI3920Hip3CheckAndSubdeployers115Tests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_rebuild()
        self.doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.bodies = (PACKET / "bodies.bin").read_bytes()
        self.components = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]

    def test_manifest_sha256(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3920-hip3-check-and-subdeployers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'ext.rs', 'hip3_check.rs', 'offline.log', 'rebuild.py', 'records.json', 'subdeployers.rs'])
        lines = [
            line.strip()
            for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            want, rel = line.split("  ", 1)
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), want, rel)

    def test_committed_artifacts_and_negative_controls(self):
        bin_data = (ROOT / "artifacts" / "node" / "115" / "hl-node").read_bytes()
        fdes = self.mod.load_fde_map()
        sm = self.mod.verify_records(self.doc, self.bodies, bin_data, fdes, live_units=None)
        self.assertEqual(sm["window_count"], 5)
        self.assertEqual(sm["first_party_windows"], 3)
        self.assertEqual(sm["first_party_bytes"], 924)
        self.assertEqual(sm["dependency_windows"], 2)
        self.assertEqual(sm["dependency_bytes"], 1161)
        self.assertEqual(sm["raw_equal_windows"], 2)
        self.assertEqual(sm["total_bytes"], 2085)
        self.assertEqual(sm["relocation_bytes"], 180)
        rejected = self.mod.run_negative_controls(self.doc, self.bodies, bin_data, fdes)
        self.assertEqual(rejected, 6)

    def test_staged_byte_progress_load_coverage(self):
        reg = _load_registry(ROOT)
        delta = self.mod.build_delta(self.doc)
        merged = {
            **reg,
            "evidence_sha256": {**reg["evidence_sha256"], **delta["evidence_sha256"]},
        }
        existing_ids = {w["id"] for w in reg["windows"]}
        new_wins = [w for w in delta["windows"] if w["id"] not in existing_ids]
        merged["windows"] = reg["windows"] + new_wins
        scratch = ROOT / "work" / "i3920"
        scratch.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=scratch) as td:
            staged = Path(td) / "staged-byte-windows.json"
            staged.write_text(json.dumps(merged), encoding="utf-8")
            cov = byte_progress.load_coverage(ROOT, str(staged.relative_to(ROOT)), self.components)
        by_id = {w["id"]: w for w in cov["windows"]}
        for spec in self.mod.WINDOW_SPECS:
            row = by_id[spec["id"]]
            self.assertEqual(row["component"], "dex-registry")
            self.assertTrue(row["relocation_qualified"], spec["id"])
            if spec["dependency"] is None:
                self.assertNotIn("dependency", row)
                self.assertEqual(row["bytes"], 308)
            else:
                self.assertEqual(row["dependency"], "rust-alloc")
                self.assertTrue(row["raw_equal"], spec["id"])
                self.assertEqual(row["relocation_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
