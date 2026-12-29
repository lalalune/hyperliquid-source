"""Recheck the RE-004-node115-perp-meta-readers packet against node #115 and the window registry."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / 'research/work-items/RE-004-node115-perp-meta-readers'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402


class PerpMetaReaders(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-perp-meta-readers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'harness.patch', 'offline.log', 'plan.json', 'replay.py'])
        for line in (PKT / 'MANIFEST.sha256').read_text().splitlines():
            want, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), want, rel)

    def test_bodies_match_the_target(self):
        out = subprocess.run([sys.executable, '-B', str(PKT / 'replay.py'), '--verify'], capture_output=True, text=True, check=True).stdout
        self.assertIn('verified 2 windows 9123 bytes 8419 raw-equal', out)

    def test_a_changed_byte_is_reported(self):
        doc, pool = json.loads((PKT / 'census.json').read_text()), (PKT / 'bodies.bin').read_bytes()
        for w in doc['windows']:
            body = pool[w['offset']:w['offset'] + w['end'] - w['start']]
            self.assertEqual(compare(body, body, w['relocations'])['non_relocation_difference_offsets'], [])
            masked = {r['offset'] + i for r in w['relocations'] for i in range(4)}
            at = next(i for i in range(len(body) // 2, len(body)) if i not in masked)
            bad = bytearray(body)
            bad[at] ^= 1
            self.assertEqual(compare(bytes(bad), body, w['relocations'])['non_relocation_difference_offsets'], [at])

    def test_registry_holds_exactly_the_census(self):
        doc = json.loads((PKT / 'census.json').read_text())
        rows = [w for w in json.loads((ROOT / 'research/byte-windows/five-assets-match-1225.json').read_text())['windows']
                if w['id'].startswith('node115-assets-perp-meta-readers-')]
        self.assertEqual([(w['start'], w['end'], w['component']) for w in rows],
                         [(w['start'], w['end'], w['component']) for w in doc['windows']])


if __name__ == '__main__':
    unittest.main()
