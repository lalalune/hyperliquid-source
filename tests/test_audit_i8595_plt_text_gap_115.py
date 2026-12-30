import hashlib
import importlib.util
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / 'research/work-items/RE-002-i3929-release-plt-and-text-gap-audit'


def _load_audit():
    spec = importlib.util.spec_from_file_location(
        'i8595_plt_text_gap_audit', PACKET_DIR / 'plt_text_gap_audit.py'
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit = _load_audit()


class TestAuditI8595PltTextGap115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-release-plt-and-text-gap-audit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'plt_text_gap_audit.py', 'records.json'])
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

    def test_live_plt_and_text_gaps_match_committed_records(self):
        committed = audit.load_json(PACKET_DIR / 'records.json')
        live = audit.analyze_plt_and_text_gaps(REPO_ROOT / audit.TARGET_REL)
        audit.assert_invariants(live)
        self.assertEqual(live, committed)
        self.assertEqual(live['plt_and_crt']['plt_exact_got_plt_matches'], 278)
        self.assertEqual(live['text_partition']['unaccounted_text_bytes'], 0)
        self.assertEqual(live['text_partition']['non_padding_region_count'], 4)

    def test_negative_corruption_controls_fail_closed(self):
        committed = audit.load_json(PACKET_DIR / 'records.json')
        controls = audit.run_negative_controls(committed)
        self.assertEqual(len(controls), 6)


if __name__ == '__main__':
    unittest.main()
