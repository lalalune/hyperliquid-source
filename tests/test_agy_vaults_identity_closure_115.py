"""Unit tests and fail-closed controls for RE-001 #3925 node #115 vaults identity audit (gate open).

The windows, callees, data and unwind records pass. The gate stays open while owners are undecided.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-agy-vaults-identity-closure"
TARGET = ROOT / "artifacts/node/115/hl-node"

spec = importlib.util.spec_from_file_location("agy_vaults_identity_closure_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AgyVaultsIdentityClosure115Tests(unittest.TestCase):
    def test_manifest_sha256_covers_packet(self):
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        rows = [line.strip().split("  ", 1) for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 7)
        for want, name in rows:
            got = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {name}")
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {"MANIFEST.sha256"})

    def test_progress_json_vaults_identity_gate_open_and_valid(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import catalogue

        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        prog = json.loads((ROOT / "research/progress.json").read_text(encoding="utf-8"))
        catalogue.validate_progress(comps, prog, ROOT)
        done, total = catalogue.progress_totals(comps, prog)
        self.assertEqual(total, 92)
        self.assertGreaterEqual(done, 73)
        row = prog["components"]["vaults"]
        self.assertEqual(row["gates"], {"mapped": True, "built": True, "behavior": True, "identity": False})
        self.assertEqual(row["total_function_windows"], 272)
        self.assertEqual(row["raw_equal_bodies"], 272)
        self.assertEqual(row["normalized_only_bodies"], 0)
        self.assertIn(
            "research/work-items/RE-001-node115-agy-vaults-identity-closure/records.json",
            row["evidence"],
        )

    @unittest.skipUnless(TARGET.is_file(), "node #115 binary required")
    def test_live_audit_and_controls_pure_stdlib(self):
        committed = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        ctx = verify.build_context(ROOT)
        live = verify.compute_audit(ROOT, ctx=ctx)
        self.assertEqual(live, committed)
        p = live["pillars"]
        self.assertEqual(p["denominator"]["total_function_windows"], 272)
        self.assertEqual(p["denominator"]["first_party_raw_equal"], 272)
        self.assertEqual(p["denominator"]["first_party_bytes"], 406465)
        own = p["ownership"]
        self.assertFalse(live["gates"]["identity"])
        self.assertEqual(own["counted_undecided"], ["0x2bdd3b0", "0x3694920", "0x46dba10", "0x54a45a0", "0x54a4cb0"])
        self.assertEqual(own["counted_undecided_bytes"], 6430)
        self.assertEqual(own["uncounted_undecided"], ["0x2bddac0", "0x54a53c0", "0x54a6000"])
        self.assertEqual(own["uncounted_undecided_bytes"], 8649)
        self.assertEqual(p["code_identity"]["global_code_overlaps"], 0)
        self.assertEqual(p["call_and_got_closure"]["direct_targets_unregistered"], 0)
        self.assertEqual(p["call_and_got_closure"]["got_text_targets_unregistered"], 0)
        self.assertEqual(p["data_and_vtable_closure"]["data_refs_total"], 658)
        self.assertEqual(p["data_and_vtable_closure"]["data_refs_uncovered"], 0)
        self.assertEqual(p["data_and_vtable_closure"]["vtable_text_slots_unregistered"], 0)
        self.assertEqual(p["unwind_and_exceptions"]["first_party_equal"], 272)
        self.assertEqual(p["unwind_and_exceptions"]["first_party_missing"], 0)
        self.assertEqual(p["unwind_and_exceptions"]["dependency_equal"], 4)
        self.assertEqual(p["unwind_and_exceptions"]["dependency_missing"], 0)
        self.assertEqual(verify.run_controls(ROOT, ctx=ctx), 8)


if __name__ == "__main__":
    unittest.main()
