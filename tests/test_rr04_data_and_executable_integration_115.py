import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / 'research/work-items/RE-002-i3929-rr04-data-and-executable-integration'


def _load_audit():
    spec = importlib.util.spec_from_file_location('i3929_rr04_audit', PACKET_DIR / 'audit.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit = _load_audit()


class TestRr04DataAndExecutableIntegration115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        manifest = PACKET_DIR / 'MANIFEST.sha256'
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-rr04-data-and-executable-integration/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'audit.py', 'ctl_source.py', 'offline.log', 'rr04_audit.json'])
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

    def test_live_rr04_invariants_and_monotonic_coverage(self):
        committed = json.loads((PACKET_DIR / 'rr04_audit.json').read_text(encoding='utf-8'))
        live = audit.build_audit(REPO_ROOT)
        audit.assert_invariants(committed)
        audit.assert_invariants(live)
        self.assertEqual(committed['target'], live['target'])
        self.assertEqual(committed['initialization_closure'], live['initialization_closure'])
        self.assertEqual(
            committed['data_rel_ro_relocation_closure'],
            live['data_rel_ro_relocation_closure'],
        )
        self.assertGreaterEqual(
            live['live_unwind_and_vtable_coverage']['data_rel_ro_unique_text_fdes_matched'],
            committed['live_unwind_and_vtable_coverage']['data_rel_ro_unique_text_fdes_matched'],
        )

    def test_negative_corruption_controls_fail_closed(self):
        live = audit.build_audit(REPO_ROOT)
        controls = audit.run_negative_controls(live)
        self.assertEqual(len(controls), 13)

    def test_mallctl_tree_matches_vendored_ctl_c(self):
        done = subprocess.run([sys.executable, '-B', str(PACKET_DIR / 'ctl_source.py')],
                              capture_output=True, text=True, check=True).stdout
        self.assertTrue(done.startswith('18 node arrays of ctl.c equal the target'))
        self.assertEqual(done.count(': rejected ('), 3)


if __name__ == '__main__':
    unittest.main()
