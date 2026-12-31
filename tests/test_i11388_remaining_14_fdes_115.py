"""RE-002 #11388: verify binary-backed written-reason ledger for the 6 remaining uncompared z_forks FDEs."""
import hashlib
import importlib.util
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-002-i11388-remaining-14-fdes"


def _load_verifier():
    spec = importlib.util.spec_from_file_location(
        "_i11388_remaining_14_fdes_verify", PACKET_DIR / "verify.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verifier = _load_verifier()


class TestI11388Remaining14Fdes115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        manifest = PACKET_DIR / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11388-remaining-14-fdes/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'records.json', 'verify.py'])
        self.assertTrue(manifest.is_file())
        rows = [
            line.strip().split("  ", 1)
            for line in manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(rows), 4)
        for want, name in rows:
            target = PACKET_DIR / name
            self.assertTrue(target.is_file(), f"missing {name}")
            got = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {name}")

    def test_live_records_match_committed_and_invariants(self):
        snap = verifier.load_json(PACKET_DIR / "records.json")
        live = verifier.build_records(REPO_ROOT)
        verifier.assert_invariants(snap, REPO_ROOT)
        verifier.assert_invariants(live, REPO_ROOT)
        self.assertEqual(live, snap)
        self.assertEqual(live["summary"]["uncompared_location_fdes_total"], 6)
        self.assertEqual(live["summary"]["uncompared_bytes_total"], 71711)
        self.assertTrue(live["summary"]["all_have_written_reason"])
        self.assertFalse(live["summary"]["claims_byte_match_or_gate_change"])

    def test_negative_controls_fail_closed(self):
        snap = verifier.load_json(PACKET_DIR / "records.json")
        caught = verifier.run_negative_controls(snap, REPO_ROOT)
        self.assertEqual(len(caught), 7)


if __name__ == "__main__":
    unittest.main()
