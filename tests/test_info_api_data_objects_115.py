import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-015-node115-info-api-data-objects'


class InfoApiDataObjects115Test(unittest.TestCase):
    def test_manifest(self) -> None:
        rows = [l.split(None, 1) for l in (PKT / 'MANIFEST.sha256').read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(rows), 4)
        for digest, rel in rows:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)

    def test_reproduces_observations(self) -> None:
        out = subprocess.run([sys.executable, '-B', str(PKT / 'objects.py')], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        got = json.loads(out)
        stored = json.loads((PKT / 'observations.json').read_text())
        fixed = ('objects', 'bytes', 'equal', 'exclusive_bytes')
        for key in fixed + ('unequal_bytes_without_code_user',):
            self.assertEqual(got['summary'][key], stored['summary'][key], key)
        for kind, row in stored['by_kind'].items():
            for key in ('objects', 'bytes', 'equal', 'exclusive_bytes'):
                self.assertEqual(got['by_kind'][kind][key], row[key], (kind, key))
        # Registry-dependent: grows as windows land, never shrinks below the committed run.
        self.assertGreaterEqual(got['summary']['unequal_bytes_all_code_users_registered'],
                                stored['summary']['unequal_bytes_all_code_users_registered'])
        self.assertEqual(len(got['objects']), stored['summary']['objects'])
        self.assertEqual(sum(o['size'] for o in got['objects']), stored['summary']['bytes'])
        self.assertLessEqual(got['summary']['equal'], got['summary']['bytes'])
        self.assertEqual(got['by_kind']['panic location']['equal'], 0)
        checks = got['jump_tables_checked_against_packets']
        self.assertEqual([(c['function'], c['entries'], c['equal']) for c in checks],
                         [('0x2e3ed10', 32, True), ('0x29738e0', 111, True)])
        self.assertEqual(got['summary']['unequal_bytes_equal_in_info_packet'], 572)
        src = got['tables_implied_by_harness_source']
        self.assertEqual(src['entries'], 55)
        for key in ('lengths_equal', 'weights_equal', 'name_pointers_relocated', 'names_equal', 'pointer_words_zero'):
            self.assertTrue(src[key], key)
        self.assertEqual(got['summary']['unequal_bytes_source_implied'], 1320)
        vt, vt0 = got['vtable_slots'], stored['vtable_slots']
        self.assertEqual((vt['vtables'], vt['bytes'], vt['pointer_slots'], vt['plain_words']), (160, 5128, 278, 363))
        self.assertGreaterEqual(vt['pointer_slots_at_registered_window_start'], vt0['pointer_slots_at_registered_window_start'])
        self.assertEqual(vt['pointer_slots_at_registered_window_start'] + vt['pointer_slots_at_unmatched_candidate']
                         + len(vt['unregistered_targets']), vt['pointer_slots'])

    def test_source_tables_control(self) -> None:
        import tempfile
        rs = (ROOT / 'research/work-items/RE-015-node115-info-api-identity-batch-9/harness/myinner/src/request.rs').read_text()
        for bad in (rs.replace('    WebData2 20,', '    WebData2 21,'), rs.replace('    WebData2 20,', '    WebDatb2 20,')):
            self.assertNotEqual(bad, rs)
            with tempfile.NamedTemporaryFile('w', suffix='.rs') as fh:
                fh.write(bad); fh.flush()
                out = subprocess.run([sys.executable, '-B', str(PKT / 'objects.py'), '--source', fh.name], cwd=ROOT,
                                     capture_output=True, text=True, check=True).stdout
            got = json.loads(out)
            self.assertEqual(got['summary']['unequal_bytes_source_implied'], 0)
            src = got['tables_implied_by_harness_source']
            self.assertFalse(src['weights_equal'] and src['names_equal'] and src['lengths_equal'])


if __name__ == '__main__':
    unittest.main()
