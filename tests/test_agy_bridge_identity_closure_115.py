"""Unit tests and fail-closed controls for RE-011 #3917 node #115 bridge identity audit (gate open).

The windows, callees, data and unwind records of the pinned list pass. The gate stays open: the list is not the whole component
(RE-001-node115-identity-gate-scopes).
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-agy-bridge-identity-closure"
TARGET = ROOT / "artifacts/node/115/hl-node"

spec = importlib.util.spec_from_file_location("agy_bridge_identity_closure_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AgyBridgeIdentityClosure115Tests(unittest.TestCase):
    def test_manifest_sha256_covers_packet(self):
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        rows = [line.strip().split("  ", 1) for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 8)
        for want, name in rows:
            got = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {name}")
        files = {p.relative_to(PACKET).as_posix() for p in sorted(PACKET.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_progress_json_bridge_identity_gate_open_and_valid(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import catalogue

        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        prog = json.loads((ROOT / "research/progress.json").read_text(encoding="utf-8"))
        catalogue.validate_progress(comps, prog, ROOT)
        done, total = catalogue.progress_totals(comps, prog)
        self.assertEqual(total, 92)
        self.assertGreaterEqual(done, 72)
        row = prog["components"]["bridge"]
        self.assertEqual(row["gates"], {"mapped": True, "built": True, "behavior": True, "identity": False})
        self.assertEqual(row["total_function_windows"], 424)
        self.assertEqual(row["raw_equal_bodies"], 424)
        self.assertEqual(row["normalized_only_bodies"], 0)
        self.assertIn(
            "research/work-items/RE-011-node115-agy-bridge-identity-closure/records.json",
            row["evidence"],
        )

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_live_audit_and_controls_pure_stdlib(self):
        committed = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        ctx = verify.build_context(ROOT)
        live = verify.compute_audit(ROOT, ctx=ctx)
        self.assertEqual(live, committed)
        p = live["pillars"]
        self.assertEqual(p["denominator"]["counted_binary_inventory_windows"], 424)
        self.assertEqual(p["denominator"]["first_party_windows"], 388)
        self.assertEqual(p["denominator"]["owners_bridge_open"], 0)
        self.assertEqual(p["code_identity"]["counted_raw_equal"], 424)
        self.assertEqual(p["code_identity"]["first_party_raw_equal"], 388)
        self.assertEqual(p["code_identity"]["global_code_overlaps"], 0)
        self.assertEqual(p["call_and_got_closure"]["code_destinations_unregistered"], 0)
        self.assertEqual(p["data_and_vtable_closure"]["data_refs_uncovered"], 0)
        self.assertEqual(p["unwind_and_exceptions"]["counted_equal"], 424)
        self.assertEqual(p["unwind_and_exceptions"]["counted_missing"], 0)
        self.assertEqual(p["unwind_and_exceptions"]["first_party_equal"], 388)
        self.assertEqual(p["unwind_and_exceptions"]["first_party_missing"], 0)
        self.assertEqual(p["unwind_and_exceptions"]["dependency_equal"], 113)
        self.assertEqual(p["unwind_and_exceptions"]["dependency_missing"], 0)
        self.assertEqual(p["unwind_and_exceptions"]["final_callees_equal"], 2)
        self.assertEqual(verify.run_controls(ROOT, ctx=ctx), 8)


if __name__ == "__main__":
    unittest.main()
