import hashlib
import importlib.util
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / 'research/work-items/RE-002-i3929-release-relro-str-and-rtti-closure'


def _load_audit():
    spec = importlib.util.spec_from_file_location(
        'i8595_relro_rtti_audit', PACKET_DIR / 'relro_rtti_audit.py'
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit = _load_audit()


class TestAuditI8595RelroStrRtti115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        manifest = PACKET_DIR / 'MANIFEST.sha256'
        self.assertTrue(manifest.is_file())
        rows = [
            line.strip().split('  ', 1)
            for line in manifest.read_text(encoding='utf-8').splitlines()
            if line.strip()
        ]
        self.assertEqual({name for _, name in rows}, {'README.md', 'offline.log', 'records.json', 'relro_rtti_audit.py'})
        for want, name in rows:
            target = PACKET_DIR / name
            self.assertTrue(target.is_file(), f'missing {name}')
            got = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(got, want, f'digest mismatch for {name}')

    def test_live_relro_and_rtti_closure_matches_committed_records(self):
        committed = audit.load_json(PACKET_DIR / 'records.json')
        live = audit.analyze_relro_closure(REPO_ROOT / audit.TARGET_REL)
        audit.assert_invariants(live)
        self.assertEqual(live, committed)
        self.assertEqual(live['cpp_rtti_provenance']['by_origin']['unknown'], 0)
        self.assertEqual(live['data_rel_ro_totals']['total_relocs'], 52267)

    def test_negative_corruption_controls_fail_closed(self):
        committed = audit.load_json(PACKET_DIR / 'records.json')
        controls = audit.run_negative_controls(committed)
        self.assertEqual(len(controls), 6)


if __name__ == '__main__':
    unittest.main()
