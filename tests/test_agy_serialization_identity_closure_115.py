"""Unit tests and fail-closed controls for RE-005 node #115 serialization identity-gate closure."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-agy-serialization-identity-closure"

spec = importlib.util.spec_from_file_location("agy_ser_identity_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class AgySerializationIdentityClosure115Tests(unittest.TestCase):
    def test_manifest_sha256(self):
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        lines = [line.strip() for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual({ln.split(None, 1)[1].strip().lstrip("*") for ln in lines if ln.strip()}, {'README.md', 'records.json', 'verify.py'})
        for line in lines:
            want, name = line.split("  ", 1)
            got = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {name}")

    def test_live_audit_matches_committed_records(self):
        committed = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        live = verify.compute_audit(ROOT)
        self.assertEqual(live, committed)
        self.assertEqual(live["denominator"]["first_party_functions"], 192)
        self.assertEqual(live["denominator"]["first_party_raw_equal"], 192)
        self.assertEqual(live["denominator"]["first_party_normalized_only"], 0)
        self.assertEqual(live["denominator"]["first_party_bytes"], 101429)
        self.assertEqual(live["data_and_vtables"]["rodata_destinations_covered"], 113)
        self.assertEqual(live["data_and_vtables"]["rodata_destinations_total"], 113)
        self.assertEqual(live["data_and_vtables"]["relro_destinations_covered"], 27)
        self.assertEqual(live["data_and_vtables"]["relro_destinations_total"], 27)
        self.assertEqual(live["data_and_vtables"]["dispatch_tables_verified"], 25)
        self.assertEqual(live["relocations_and_calls"]["unregistered_call_targets"], 0)
        self.assertEqual(live["unwind_and_exceptions"]["first_party_unwind_verified"], 192)
        self.assertEqual(live["unwind_and_exceptions"]["dependency_unwind_verified"], 54)

    def test_progress_json_identity_gate_is_closed(self):
        prog = json.loads((ROOT / "research/progress.json").read_text(encoding="utf-8"))
        row = prog["components"]["serialization"]
        self.assertEqual(row["gates"], {"mapped": True, "built": True, "behavior": True, "identity": True})
        self.assertEqual(row["total_function_windows"], 192)
        self.assertEqual(row["raw_equal_bodies"], 192)
        self.assertEqual(row["normalized_only_bodies"], 0)
        self.assertIn(
            "research/work-items/RE-005-node115-agy-serialization-identity-closure/records.json",
            row["evidence"],
        )

    def test_negative_corruption_controls_fail_closed(self):
        results = verify.run_self_tests(ROOT)
        self.assertEqual(len(results), 7)


if __name__ == "__main__":
    unittest.main()
