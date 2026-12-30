import hashlib
import importlib.util
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / 'research/work-items/RE-002-i3929-release-lsda-tdata-audit'


def _load_audit():
    spec = importlib.util.spec_from_file_location(
        'i8595_lsda_tdata_audit', PACKET_DIR / 'lsda_tdata_audit.py'
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit = _load_audit()


class TestAuditI8595LsdaTdata115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-release-lsda-tdata-audit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'lsda_tdata_audit.py', 'offline.log', 'records.json'])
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

    def test_live_lsda_and_tdata_match_committed_records(self):
        committed = audit.load_json(PACKET_DIR / 'records.json')
        live = audit.analyze_elf_lsda_tdata(REPO_ROOT / audit.TARGET_REL)
        audit.assert_target_invariants(live)
        self.assertEqual(live, committed['target_115'])
        self.assertEqual(live['gcc_except_table']['cs_outside_fde'], 0)
        self.assertEqual(live['gcc_except_table']['lp_outside_fde'], 0)
        self.assertEqual(live['tdata']['nonzero_qwords_count'], 34)

    def test_negative_corruption_controls_fail_closed(self):
        committed = audit.load_json(PACKET_DIR / 'records.json')
        controls = audit.run_negative_controls(committed['target_115'])
        self.assertEqual(len(controls), 6)


if __name__ == '__main__':
    unittest.main()
