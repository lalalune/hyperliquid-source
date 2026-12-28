"""RE-002 #3929: verify binary-backed RR-02/RR-05 z_forks closure and license audit."""
import hashlib
import importlib.util
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-002-i3929-zforks-closure-and-license-audit"


def _load_audit():
    spec = importlib.util.spec_from_file_location("i3929_zforks_audit", PACKET_DIR / "audit.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit = _load_audit()


class TestZforksClosureAndLicenseAudit115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        manifest = PACKET_DIR / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-zforks-closure-and-license-audit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'audit.py', 'offline.log', 'zforks_audit.json'])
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

    def test_live_zforks_audit_invariants_and_monotonic_baseline(self):
        snap = audit.load_json(PACKET_DIR / "zforks_audit.json")
        live = audit.build_audit(REPO_ROOT)
        audit.assert_invariants(snap, REPO_ROOT)
        audit.assert_invariants(live, REPO_ROOT)
        audit.assert_monotonic(live, snap)
        self.assertEqual(live["summary"]["total_zforks"], 8)
        self.assertEqual(live["summary"]["permissive_upstream_licenses"], 8)
        self.assertEqual(live["summary"]["non_permissive_upstream_licenses"], 0)
        self.assertEqual(live["summary"]["rr02_status"], "open")

    def test_negative_controls_fail_closed(self):
        live = audit.build_audit(REPO_ROOT)
        caught = audit.run_negative_controls(live, REPO_ROOT)
        self.assertEqual(len(caught), 10)


if __name__ == "__main__":
    unittest.main()
