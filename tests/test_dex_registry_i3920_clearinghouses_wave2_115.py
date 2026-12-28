"""Verification and negative controls for RE-007-i3920-dex-registry-clearinghouses-wave2 (Issue #3920)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3920-dex-registry-clearinghouses-wave2"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "dex_registry_i3920_clearinghouses_wave2", PACKET / "verify.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to load verify.py module spec")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _same_extent_candidates(registry):
    """dex-registry windows that are labelled unmatched same-extent candidates: these are not relocation-qualified by design."""
    return sum(
        1
        for w in registry["windows"]
        if w.get("target") == "node115"
        and w.get("component") == "dex-registry"
        and "unmatched same-extent candidate" in w.get("label", "")
    )


class DexRegistryI3920ClearinghousesWave2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_verifier()
        cls.doc = json.loads((PACKET / "windows.json").read_text(encoding="utf-8"))
        cls.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_manifest_sha256_and_forbid_unsafe(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3920-dex-registry-clearinghouses-wave2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'app/Cargo.toml', 'app/src/main.rs', 'bodies.bin', 'ext/Cargo.toml', 'ext/src/lib.rs', 'verify.py', 'windows.json'])
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"MANIFEST mismatch for {rel}")
        for rs in sorted(PACKET.rglob("*.rs")):
            self.assertIn("#![forbid(unsafe_code)]", rs.read_text(encoding="utf-8"))

    def test_offline_verification_and_controls(self) -> None:
        bodies, doc, delta = self.mod.verify_committed_offline(ROOT, self_test=True)
        self.assertEqual(bodies, self.bodies)
        self.assertEqual(doc, self.doc)
        self.assertNotIn("python", doc.get("compiler", {}))
        s = doc["summary"]
        self.assertEqual(s["fdes"], 6)
        self.assertEqual(s["total_bytes"], 2805)
        self.assertEqual(s["raw_equal_bytes"], 2602)
        self.assertEqual(s["total_relocations"], 90)
        self.assertEqual(s["placed_relocations"], 33)
        self.assertEqual(s["surviving_relocations"], 57)
        self.assertEqual(s["non_relocation_diffs"], 0)
        neg = doc["negative_controls"]
        self.assertEqual(neg["wrong_digest_rejected"], 1)
        self.assertEqual(neg["fde_shift4_rejected"], 6)
        self.assertEqual(neg["non_reloc_bitflip_rejected"], 6)
        self.assertEqual(neg["truncation_rejected"], 6)
        self.assertEqual(neg["placed_reloc_shift8_rejected"], 33)
        self.assertEqual(len(delta["windows"]), 6)

    def test_live_double_build_and_rust_unit_tests(self) -> None:
        probe = subprocess.run(
            ["cargo", "+1.95.0", "metadata", "--offline", "--locked", "--format-version=1"],
            cwd=PACKET,
            env=self.mod.cargo_env(),
            capture_output=True,
            text=True,
        )
        if probe.returncode != 0:
            self.skipTest(f"Offline cargo cache lacks locked tikv-jemallocator: {probe.stderr.strip()}")
        bodies, doc, _delta = self.mod.run_build_and_verify(
            ROOT, write=False, self_test=True, double_build=True, rust_tests=True
        )
        self.assertEqual(bodies, self.bodies)
        self.assertEqual(doc, self.doc)

    def test_registry_or_staged_delta_passes_byte_progress(self) -> None:
        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        reg = bp.load_registry(ROOT, "research/byte-windows.json")
        dex_windows = [w for w in reg["windows"] if w.get("component") == "dex-registry"]
        existing_ids = {w["id"] for w in reg["windows"]}

        def _overlaps_existing(start: int, end: int) -> bool:
            for w in reg["windows"]:
                if w["start"] < end and start < w["end"]:
                    return True
            return False

        _bodies, _doc, delta = self.mod.verify_committed_offline(ROOT, self_test=False)
        net_new = [
            w
            for w in delta["windows"]
            if w["id"] not in existing_ids and not _overlaps_existing(w["start"], w["end"])
        ]
        net_new_bytes = sum(w["end"] - w["start"] for w in net_new)

        base_ev = {}
        pinned = reg["evidence_sha256"]

        def _collect_ev(obj):
            if isinstance(obj, str):
                key = obj.split("#", 1)[0]
                if key in pinned:
                    base_ev[key] = pinned[key]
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

        if not net_new:
            self.assertEqual(base_dex["windows"] - base_dex["relocation_qualified_windows"], _same_extent_candidates(base_scoped))
            return

        staged = json.loads(json.dumps(base_scoped))
        staged["evidence_sha256"].update(delta["evidence_sha256"])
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
            self.assertEqual(dex_cov["windows"] - dex_cov["relocation_qualified_windows"], _same_extent_candidates(staged))


if __name__ == "__main__":
    unittest.main()
