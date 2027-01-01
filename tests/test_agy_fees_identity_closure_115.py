"""Unit tests and fail-closed controls for RE-004 #3913 node #115 fees identity audit (gate open).

The windows, callees, data and unwind records of the pinned list pass. The gate stays open: the list is not the whole component
(RE-001-node115-identity-gate-scopes).
"""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT_DATA = ROOT / "research/work-items/RE-004-node115-agy-fees-data-closure"
PKT_UW = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-agy-fees-closure"
PKT_CL = ROOT / "research/work-items/RE-004-node115-agy-fees-identity-closure"
TARGET = ROOT / "artifacts/node/115/hl-node"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class AgyFeesIdentityClosure115Tests(unittest.TestCase):
    def _check_manifest(self, pkt: Path, expected_count: int):
        manifest = pkt / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file(), f"missing {manifest}")
        rows = [line.strip().split("  ", 1) for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), expected_count)
        for want, name in rows:
            got = hashlib.sha256((pkt / name).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {pkt.name}/{name}")
        files = {p.relative_to(pkt).as_posix() for p in sorted(pkt.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_manifests_sha256_cover_all_three_packets(self):
        self._check_manifest(PKT_DATA, 4)
        self._check_manifest(PKT_UW, 4)
        self._check_manifest(PKT_CL, 6)

    def test_progress_json_fees_identity_gate_open_and_valid(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import catalogue

        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        prog = json.loads((ROOT / "research/progress.json").read_text(encoding="utf-8"))
        catalogue.validate_progress(comps, prog, ROOT)
        done, total = catalogue.progress_totals(comps, prog)
        self.assertEqual(total, 92)
        self.assertGreaterEqual(done, 72)
        row = prog["components"]["fees"]
        self.assertEqual(row["gates"], {"mapped": True, "built": True, "behavior": True, "identity": False})
        self.assertEqual(row["total_function_windows"], 488)
        self.assertEqual(row["raw_equal_bodies"], 488)
        self.assertEqual(row["normalized_only_bodies"], 0)
        self.assertIn(
            "research/work-items/RE-004-node115-agy-fees-identity-closure/records.json",
            row["evidence"],
        )

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_data_closure_and_controls_pure_stdlib(self):
        mod = _load("agy_fees_data_closure_verify", PKT_DATA / "verify.py")
        mod.self_test(ROOT)

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_unwind_sweep_and_controls_pure_stdlib(self):
        mod = _load("agy_fees_unwind_sweep_verify", PKT_UW / "verify.py")
        mod.self_test(ROOT) if hasattr(mod, "self_test") else mod.verify(self_test=True)

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_full_six_pillar_audit_and_controls_pure_stdlib(self):
        mod = _load("agy_fees_identity_closure_verify", PKT_CL / "verify.py")
        mod.self_test(ROOT)


if __name__ == "__main__":
    unittest.main()
