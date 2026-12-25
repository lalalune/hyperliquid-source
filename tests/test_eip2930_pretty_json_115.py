"""Recorded check of the alloy access-list and withdrawal JSON serializer windows (#3906). Static only."""
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i3906-eip2930-pretty-json'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  

SPEC = importlib.util.spec_from_file_location('eip2930_pretty_census', PACKET / 'census.py')
census = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(census)


class Eip2930Pretty(unittest.TestCase):
    def test_recorded(self):
        out = subprocess.run([sys.executable, str(PACKET / 'census.py'), '--recorded'],
                             capture_output=True, text=True, check=True).stdout
        for row in ('0x22cf700..0x22cf87b 379 bytes, 332 raw-equal, 0 differences outside 52',
                    '0x22cf880..0x22cfa4e 462 bytes, 418 raw-equal, 0 differences outside 48',
                    '0x22a20c0..0x22a2310 592 bytes, 534 raw-equal, 0 differences outside 64'):
            self.assertIn(row, out)
        self.assertEqual(out.count('single-bit flips outside relocations rejected'), 3)

    def test_registered_once(self):
        index = byte_progress.load_registry(ROOT)
        for spec in census.TARGETS:
            rows = [w for w in index['windows'] if w.get('target') == 'node115'
                    and w['start'] < spec['end'] and spec['start'] < w['end']]
            self.assertEqual([(w['id'], w['start'], w['end'], w.get('dependency')) for w in rows],
                             [(census.WINDOW_PREFIX + '%x' % spec['start'], spec['start'], spec['end'], 'vendored-crates')])

    def test_delta_matches_committed_files(self):
        doc = json.loads((PACKET / 'census.json').read_bytes())
        body = (PACKET / 'bodies.bin').read_bytes()
        delta = census.build_delta(doc['records'], census.sha(body), census.sha((PACKET / 'census.json').read_bytes()))
        self.assertEqual(sum(w['source']['length'] for w in delta['windows']), len(body))
        for w, r in zip(delta['windows'], doc['records']):
            self.assertEqual(w['target_body_sha256'], r['target_body_sha256'])
            self.assertEqual(w['source']['offset'], r['source_offset'])


if __name__ == '__main__':
    unittest.main()
