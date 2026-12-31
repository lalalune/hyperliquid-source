import hashlib
import importlib.util
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO_ROOT
    / 'research/work-items/RE-002-i3929-release-component-lockfile-and-gates-scorecard'
)


def _load_audit():
    spec = importlib.util.spec_from_file_location(
        'i8595_scorecard_audit', PACKET_DIR / 'scorecard_audit.py'
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit = _load_audit()


class TestAuditI8595ComponentGatesScorecard115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-release-component-lockfile-and-gates-scorecard/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'scorecard.json', 'scorecard_audit.py'])
        manifest = PACKET_DIR / 'MANIFEST.sha256'
        self.assertTrue(manifest.is_file())
        rows = [
            line.strip().split('  ', 1)
            for line in manifest.read_text(encoding='utf-8').splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(rows), 4)
        for want, name in rows:
            target = PACKET_DIR / name
            self.assertTrue(target.is_file(), f'missing {name}')
            got = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(got, want, f'digest mismatch for {name}')

    def test_live_scorecard_invariants_and_monotonic_gates(self):
        committed = audit.load_json(PACKET_DIR / 'scorecard.json')
        live = audit.build_scorecard(REPO_ROOT)
        audit.assert_scorecard_invariants(committed)
        audit.assert_scorecard_invariants(live)
        audit.assert_no_lock_regression(live, committed)
        self.assertGreaterEqual(
            live['component_gates']['passed_gates'],
            committed['component_gates']['passed_gates'],
        )
        self.assertEqual(live['component_gates']['missing_evidence_files'], [])
        self.assertEqual(
            live['component_gates']['invalid_identity_gates_without_denominator'], []
        )
        requirements = {row['id']: row['status'] for row in live['release_requirements']}
        self.assertEqual(requirements['RR-08'], 'open')
        self.assertEqual(requirements['RR-09'], 'partial')
        self.assertEqual(requirements['RR-10'], 'partial')

    def test_negative_corruption_controls_fail_closed(self):
        live = audit.build_scorecard(REPO_ROOT)
        controls = audit.run_negative_controls(live)
        self.assertEqual(len(controls), 8)


if __name__ == '__main__':
    unittest.main()
