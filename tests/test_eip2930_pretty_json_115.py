"""Recorded check of the alloy-eip2930 pretty-JSON serializer window 0x22cf700 (#3906). Static only."""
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
        self.assertIn('330 raw-equal, 0 differences outside 52 relocation bytes', out)
        self.assertIn('327 single-bit flips outside relocations rejected', out)

    def test_registered_once(self):
        index = byte_progress.load_registry(ROOT)
        rows = [w for w in index['windows'] if w.get('target') == 'node115'
                and w['start'] < census.END and census.START < w['end']]
        self.assertEqual([(w['id'], w['start'], w['end'], w.get('dependency')) for w in rows],
                         [(census.WINDOW_PREFIX + '22cf700', census.START, census.END, 'vendored-crates')])

    def test_delta_matches_committed_files(self):
        doc = json.loads((PACKET / 'census.json').read_bytes())
        body = (PACKET / 'bodies.bin').read_bytes()
        delta = census.build_delta(doc['records'], census.sha(body), census.sha((PACKET / 'census.json').read_bytes()))
        w, = delta['windows']
        self.assertEqual(w['source']['length'], len(body))
        self.assertEqual(w['target_body_sha256'], doc['records'][0]['target_body_sha256'])


if __name__ == '__main__':
    unittest.main()
