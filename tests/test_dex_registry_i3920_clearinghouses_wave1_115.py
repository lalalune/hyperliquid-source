"""Verification and negative controls for RE-007-i3920-dex-registry-clearinghouses-wave1 (Issue #3920)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3920-dex-registry-clearinghouses-wave1"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "dex_registry_i3920_clearinghouses_wave1", PACKET / "verify.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to load verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DexRegistryI3920ClearinghousesWave1Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_verifier()
        cls.doc = json.loads((PACKET / "windows.json").read_text(encoding="utf-8"))
        cls.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_manifest_sha256_integrity(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 7)
        for line in lines:
            want, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"MANIFEST mismatch for {rel}")

    def test_fresh_double_build_determinism_and_controls(self) -> None:
        bodies, doc, delta = self.mod.run_build_and_verify(ROOT, write=False, self_test=True)
        self.assertEqual(bodies, self.bodies)
        self.assertEqual(doc, self.doc)
        self.assertNotIn("python", doc.get("compiler", {}))
        s = self.doc["summary"]
        self.assertEqual(s["fdes"], 2)
        self.assertEqual(s["total_bytes"], 784)
        self.assertEqual(s["relocations"], 19)
        self.assertEqual(s["equal_non_relocation_bytes"], 708)
        self.assertEqual(s["non_relocation_diffs"], 0)
        self.assertEqual(s["negative_controls_rejected"], 8)
        self.assertEqual(len(delta["windows"]), 2)
        self.assertEqual(sum(w["end"] - w["start"] for w in delta["windows"]), 784)

    def test_registry_or_staged_delta_passes_byte_progress(self) -> None:
        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        reg = bp.load_registry(ROOT, "research/byte-windows.json")
        seen_spans = set()
        dex_windows = []
        for w in reg["windows"]:
            if w.get("component") != "dex-registry":
                continue
            sp = (w["start"], w["end"])
            if sp in seen_spans:
                continue
            seen_spans.add(sp)
            dex_windows.append(w)

        def _overlaps_existing(start: int, end: int) -> bool:
            for w in reg["windows"]:
                if w["start"] < end and start < w["end"]:
                    return True
            return False

        _bodies, _doc, delta = self.mod.run_build_and_verify(ROOT, write=False, self_test=True)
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

        for w in dex_windows:
            _collect_ev(w)

        base_scoped = dict(reg)
        base_scoped.pop("shards", None)
        base_scoped["evidence_sha256"] = dict(base_ev)
        base_scoped["windows"] = dex_windows

        stage_dir = ROOT / "work/i3920"
        stage_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
        ) as tf_base:
            json.dump(base_scoped, tf_base)
            tf_base.flush()
            base_cov = bp.load_coverage(ROOT, str(Path(tf_base.name).relative_to(ROOT)), comps)
        base_dex = base_cov["components"]["dex-registry"]

        # Other packets register explicitly partial windows (residual differences in
        # their own evidence); every window of this packet must be qualified.
        own = {(w["start"], w["end"]) for w in delta["windows"]}

        def _check_qualified(cov):
            dex = cov["components"]["dex-registry"]
            unqualified = [w for w in cov["windows"]
                           if w["component"] == "dex-registry" and not w["relocation_qualified"]]
            self.assertFalse({(w["start"], w["end"]) for w in unqualified} & own)
            # A window may lose qualification only under this explicit label.
            self.assertEqual([w["id"] for w in unqualified if "unmatched same-extent candidate" not in w["label"]], [])

        if not net_new:
            _check_qualified(base_cov)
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
            cov = bp.load_coverage(ROOT, str(Path(tf.name).relative_to(ROOT)), comps)
            dex_cov = cov["components"]["dex-registry"]
            self.assertEqual(dex_cov["windows"], base_dex["windows"] + len(net_new))
            self.assertEqual(dex_cov["bytes"], base_dex["bytes"] + net_new_bytes)
            _check_qualified(cov)


if __name__ == "__main__":
    unittest.main()
