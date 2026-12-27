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
sys.path.insert(0, str(Path(__file__).resolve().parent))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402
from registered_owner import owner  # noqa: E402
from window_coverage import unqualified  # noqa: E402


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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'assets_wave2.rs', 'bodies.bin', 'census.py', 'l1/src/perp_meta.rs', 'offline.log', 'windows.json'])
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
        assets_windows = [w for w in reg["windows"] if w.get("component") == "assets"]

        def _overlaps_existing(start: int, end: int) -> bool:
            for w in reg["windows"]:
                if w["start"] < end and start < w["end"]:
                    return True
            return False

        _bodies, _doc, delta = self.mod.run_build_and_verify(ROOT, write=False, self_test=False)
        net_new = [w for w in delta["windows"] if not _overlaps_existing(w["start"], w["end"])]
        net_new_bytes = sum(w["end"] - w["start"] for w in net_new)

        base_ev = {}
        pinned = reg["evidence_sha256"]
        def _collect_ev(obj):
            if isinstance(obj, str) and obj in pinned:
                base_ev[obj] = pinned[obj]
            elif isinstance(obj, dict):
                for v in obj.values():
                    _collect_ev(v)
            elif isinstance(obj, list):
                for v in obj:
                    _collect_ev(v)
        for w in assets_windows:
            _collect_ev(w)
        base_scoped = dict(reg)
        base_scoped.pop("shards", None)
        base_scoped["evidence_sha256"] = dict(base_ev)
        base_scoped["windows"] = assets_windows

        stage_dir = ROOT / "work/i3908"
        stage_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
        ) as tf_base:
            json.dump(base_scoped, tf_base)
            tf_base.flush()
            base_cov = bp.load_coverage(ROOT, str(Path(tf_base.name).relative_to(ROOT)), comps)
        base_assets = base_cov["components"]["assets"]

        # Assets also holds other packets' recorded near misses, so check the rows
        # that own this packet's functions: same extent, same target body, qualified.
        node = [w for w in reg["windows"] if w["target"] == "node115"]
        new_ids = {w["id"] for w in net_new}
        owners = [owner(node, w["start"], w["end"], w["target_body_sha256"])
                  for w in delta["windows"] if w["id"] not in new_ids]
        if owners:
            self.assertEqual(unqualified(ROOT, reg, owners), [])
        if not net_new:
            return

        staged = json.loads(json.dumps(base_scoped))
        staged["evidence_sha256"].update(delta["evidence_sha256"])
        existing_ids = {w["id"] for w in staged["windows"]}
        for w in net_new:
            self.assertNotIn(w["id"], existing_ids)
        staged["windows"].extend(net_new)

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
        ) as tf:
            json.dump(staged, tf)
            tf.flush()
            rel_stage = str(Path(tf.name).relative_to(ROOT))
            cov = bp.load_coverage(ROOT, rel_stage, comps)
            assets_cov = cov["components"]["assets"]
            self.assertEqual(assets_cov["windows"], base_assets["windows"] + len(net_new))
            self.assertEqual(assets_cov["bytes"], base_assets["bytes"] + net_new_bytes)
            self.assertEqual(assets_cov["relocation_qualified_windows"],
                             base_assets["relocation_qualified_windows"] + len(net_new))


if __name__ == "__main__":
    unittest.main()
