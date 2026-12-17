"""Verification and negative controls for RE-004-i3908-perp-and-spot-meta-wave2 (Issue #3908)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3908-perp-and-spot-meta-wave2"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402


def _load_census():
    spec = importlib.util.spec_from_file_location("assets_i3908_wave2_census", PACKET / "census.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to load census.py module spec")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AssetsI3908PerpAndSpotMetaWave2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_census()
        cls.doc = json.loads((PACKET / "windows.json").read_text(encoding="utf-8"))
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text = next(s for s in sections(cls.target) if s["name"] == ".text")

    def test_manifest_sha256_integrity(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            want, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"MANIFEST mismatch for {rel}")

    def test_fresh_double_build_determinism_and_controls(self) -> None:
        bodies, doc, delta = self.mod.run_build_and_verify(ROOT, write=False, self_test=True)
        self.assertEqual(bodies, self.bodies)
        self.assertEqual(doc, self.doc)
        self.assertNotIn("python", doc.get("environment", {}))
        s = self.doc["summary"]
        self.assertEqual(s["fdes"], 5)
        self.assertEqual(s["total_bytes"], 1722)
        self.assertEqual(s["relocations"], 32)
        self.assertEqual(s["equal_non_relocation_bytes"], 1594)
        self.assertEqual(s["non_relocation_diffs"], 0)
        self.assertEqual(len(delta["windows"]), 4)
        self.assertEqual(sum(w["end"] - w["start"] for w in delta["windows"]), 1302)

    def test_registry_or_staged_delta_passes_byte_progress(self) -> None:
        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        reg = bp.load_registry(ROOT, "research/byte-windows.json")
        base_cov = bp.load_coverage(ROOT, "research/byte-windows.json", comps)
        base_assets = base_cov["components"]["assets"]

        already_integrated = any(
            w.get("id") == "node115-i3908-b3-assets-perp-default-leverage-420adb0" for w in reg["windows"]
        )
        if already_integrated:
            self.assertEqual(base_assets["relocation_qualified_windows"], base_assets["windows"])
            return

        _bodies, _doc, delta = self.mod.run_build_and_verify(ROOT, write=False, self_test=False)
        staged = json.loads(json.dumps(reg))
        staged.pop("shards", None)
        staged["evidence_sha256"].update(delta["evidence_sha256"])
        existing_ids = {w["id"] for w in staged["windows"]}
        for w in delta["windows"]:
            self.assertNotIn(w["id"], existing_ids)
        staged["windows"].extend(delta["windows"])

        stage_dir = ROOT / "work/i3908"
        stage_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
        ) as tf:
            json.dump(staged, tf)
            tf.flush()
            rel_stage = str(Path(tf.name).relative_to(ROOT))
            cov = bp.load_coverage(ROOT, rel_stage, comps)
            assets_cov = cov["components"]["assets"]
            self.assertEqual(assets_cov["windows"], base_assets["windows"] + 4)
            self.assertEqual(assets_cov["bytes"], base_assets["bytes"] + 1302)
            self.assertEqual(assets_cov["relocation_qualified_windows"], assets_cov["windows"])


if __name__ == "__main__":
    unittest.main()
