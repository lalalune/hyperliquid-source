"""Explicit source length regression (seri227): every window source in
research/byte-windows/re-006-node115-book-links-exchange-copy.json must carry an explicit length equal to its window extent, matching
the 98%+ of registry entries that spell it out instead of relying on the
validator default (tools/byte_progress.py: source.get('length', end-start)).
"""
import json, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/byte-windows/re-006-node115-book-links-exchange-copy.json'
def walk(o, anc=None):
    if isinstance(o, dict):
        rng = o['end'] - o['start'] if 'start' in o and 'end' in o else o.get('size', anc)
        if isinstance(o.get('source'), dict) and 'body_sha256' in o['source']:
            yield o, rng
        for v in o.values():
            yield from walk(v, rng)
    elif isinstance(o, list):
        for v in o:
            yield from walk(v, anc)
class RegressionTests(unittest.TestCase):
    def test_every_source_length_explicit(self):
        data = json.loads(TARGET.read_text(encoding='utf-8'))
        seen = 0
        for obj, rng in walk(data):
            seen += 1
            self.assertIn('length', obj['source'], obj.get('id'))
            if obj.get('comparison_mode') != 'extent-mismatch':
                self.assertEqual(obj['source']['length'], rng, obj.get('id'))
        self.assertGreater(seen, 0)
if __name__ == '__main__':
    unittest.main()
