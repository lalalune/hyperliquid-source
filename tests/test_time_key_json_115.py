"""Recorded check of the Time object-key reader window 0x269ee40 (#3906). Static only."""
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-i3906-time-key-json'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  

SPEC = importlib.util.spec_from_file_location('time_key_json_census', PACKET / 'census.py')
census = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(census)


class TimeKeyJson(unittest.TestCase):
    def test_recorded(self):
        out = subprocess.run([sys.executable, str(PACKET / 'census.py'), '--recorded'],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn('0x269ee40..0x269f007 455 bytes, 424 raw-equal, 0 differences outside 32', out)
        self.assertEqual(out.count('single-bit flips outside relocations rejected'), 1)

    def test_registered_once(self):
        index = byte_progress.load_registry(ROOT)
        for spec in census.TARGETS:
            rows = [w for w in index['windows'] if w.get('target') == 'node115'
                    and w['start'] < spec['end'] and spec['start'] < w['end']]
            self.assertEqual([(w['id'], w['start'], w['end'], w.get('dependency')) for w in rows],
                             [(census.WINDOW_PREFIX + '%x' % spec['start'], spec['start'], spec['end'], None)])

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
