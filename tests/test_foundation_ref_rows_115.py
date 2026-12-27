"""Node #115. Placement controls on the map collector used by SeqMap Debug."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-foundation-ref-rows'
R = runpy.run_path(str(HERE / 'replay.py'))


class BorrowedRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source, cls.raw = R['inputs']()
        cls.doc = json.loads((HERE / 'records.json').read_bytes())
        cls.placed = (HERE / 'placed.bin').read_bytes()

    def test_full_body_and_frame(self):
        body, ledger = R['compare'](self.source, self.raw, self.doc)
        self.assertEqual((body, ledger), (self.placed, (HERE / 'results.tsv').read_text()))
        self.assertEqual(sum(a != b for a, b in zip(body, self.raw, strict=True)), 36)
        shard = ROOT / 'research/byte-windows/seven-orderbook-01-1226.json'
        row, = [r for r in json.loads(shard.read_bytes())['windows'] if r['start'] == 0x2cfddf0]
        self.assertEqual(row['component'], 'orderbook')
        self.assertEqual((ROOT / row['source']['path']).read_bytes(), self.placed)
        self.assertEqual(row['prior_candidate']['source']['body_sha256'], self.source['source_body_sha256'])

    def test_wrong_destinations(self):
        for i, field in enumerate(self.source['relocations']):
            source = deepcopy(self.source)
            ref = source['referents'][i]
            key = 'slot' if field['kind'] == 9 else 'node'
            ref[key] = hex(int(ref[key], 16) + 8)
            wrong = R['place'](self.raw, source, self.doc['records'][0])
            diffs = [at for at, b in enumerate(wrong) if b != self.placed[at]]
            self.assertTrue(diffs)
            self.assertTrue(all(field['offset'] <= at < field['offset'] + 4 for at in diffs))

    def test_invalid_rela_and_bindings(self):
        for key in ('width', 'offset', 'addend', 'kind'):
            bad = deepcopy(self.source)
            bad['relocations'][0][key] += 1
            with self.assertRaises(ValueError):
                R['place'](self.raw, bad, self.doc['records'][0])
        bad = deepcopy(self.source)
        bad['referents'][0]['node'] = '0x141e265'
        with self.assertRaisesRegex(ValueError, 'GOT binding'):
            R['compare'](bad, self.raw, self.doc)
