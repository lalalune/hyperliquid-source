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


if __name__ == '__main__':
    unittest.main()
