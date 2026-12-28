import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / 'research/work-items/RE-012-i3929-supervisor-delivery'


def _load_verify():
    spec = importlib.util.spec_from_file_location(
        'i3929_supervisor_delivery_verify', PACKET_DIR / 'verify.py'
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


verify = _load_verify()


class TestSupervisorDelivery115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        manifest = PACKET_DIR / 'MANIFEST.sha256'
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3929-supervisor-delivery/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'audit.json', 'offline.log', 'verify.py'])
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

    def test_live_supervisor_boundary_and_direct_startup_invariants(self):
        committed = json.loads((PACKET_DIR / 'audit.json').read_text(encoding='utf-8'))
        live = verify.build_audit(REPO_ROOT)
        verify.assert_invariants(committed)
        verify.assert_invariants(live)
        self.assertEqual(committed['artifacts'], live['artifacts'])
        self.assertEqual(
            committed['node_115_visor_string_audit']['counts_by_category'],
            live['node_115_visor_string_audit']['counts_by_category'],
        )
        self.assertEqual(live['node_115_visor_string_audit']['runtime_startup_blockers'], 0)
        self.assertFalse(live['captured_hl_visor_static_role']['executed'])

    def test_negative_corruption_controls_fail_closed(self):
        live = verify.build_audit(REPO_ROOT)
        controls = verify.run_negative_controls(live)
        self.assertEqual(len(controls), 7)


if __name__ == '__main__':
    unittest.main()
