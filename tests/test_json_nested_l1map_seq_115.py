"""Recheck the node #115 serde_json nested L1Map writers against the captured bytes."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry

HERE = ROOT / 'research/work-items/RE-002-node115-json-nested-l1map-seq'
spec = importlib.util.spec_from_file_location('json_nested_l1map_seq_compare', HERE / 'compare.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class NestedSequences(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = packet.Target()
        cls.doc = json.loads((HERE / 'windows.json').read_text())
        cls.meta = json.loads((HERE / 'bodies.json').read_text())
        cls.blob = (HERE / 'bodies.bin').read_bytes()
        cls.by_name = {}
        for c in cls.meta['bodies']:
            cls.by_name.setdefault(c['name'], []).append(c)
        cls.live = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115']
        cls.others = {w['start']: w for w in cls.live if not w['id'].startswith(packet.PREFIX)}

    def code(self, c):
        return self.blob[c['offset']:c['offset'] + c['length']]

    def body(self, r):
        return next(c for c in self.by_name[r['body']] if c['sha256'] == r['source_body_sha256'])

    def test_sources(self):
        self.assertEqual(self.meta['codegen_units'], packet.UNITS)
        for c in self.meta['bodies']:
            self.assertEqual(sha256(self.code(c)).hexdigest(), c['sha256'])

    def test_windows_and_bindings(self):
        for r in self.doc['records']:
            n = r['end'] - r['start']
            self.assertEqual(self.t.fde[r['start']], r['end'])
            c = self.body(r)
            res = compare(self.code(c), self.t.read(r['start'], n), r['relocations'])
            self.assertTrue(res['relocation_qualified'], hex(r['start']))
            self.assertEqual(res['raw_equal_bytes'], r['comparison']['raw_equal_bytes'])
            rows, bad = packet.bind(self.t, r['start'], c, self.code, self.by_name, self.others)
            self.assertEqual(bad, [], hex(r['start']))
            self.assertEqual(rows, r['bindings'])

    def test_controls(self):
        done = set()
        for r in self.doc['records']:
            if r['source_body_sha256'] in done:
                continue
            done.add(r['source_body_sha256'])
            n, c = r['end'] - r['start'], self.body(r)
            target, good = self.t.read(r['start'], n), self.code(c)
            masked = {j for x in r['relocations'] for j in range(x['offset'], x['offset'] + 4)}
            for j in (j for j in range(0, n, 97) if j not in masked):
                bad = bytearray(good)
                bad[j] ^= 1
                self.assertFalse(compare(bytes(bad), target, r['relocations'])['relocation_qualified'])
            for shift in (-1, 1):
                self.assertFalse(compare(good, self.t.read(r['start'] + shift, n), r['relocations'])['relocation_qualified'])
            swapped = dict(c, relocations=[dict(x, symbol='memcpy') if x['symbol'].startswith('core::panicking') else x for x in c['relocations']])
            self.assertTrue(packet.bind(self.t, r['start'], swapped, self.code, self.by_name, self.others)[1])

    def test_zmij_slot(self):
        """The f64 writers call zmij through the GOT slot of the registered write_to_zmij_buffer window."""
        hits = [r for r in self.doc["records"] if any(b["symbol"] == packet.ZMIJ_WRITE for b in r["bindings"])]
        self.assertEqual(sorted(hex(r["start"]) for r in hits), ["0x25303e0", "0x500af80"])
        for r in hits:
            c = self.body(r)
            b = next(b for b in r["bindings"] if b["symbol"] == packet.ZMIJ_WRITE)
            self.assertEqual(b["va"], "0x64e13d0")
            self.assertIn("RELATIVE 0x5d0e4c0", b["bound"])
            swapped = dict(c, relocations=[dict(x, symbol="memcpy") if x["symbol"] == packet.ZMIJ_WRITE else x for x in c["relocations"]])
            self.assertTrue(packet.bind(self.t, r["start"], swapped, self.code, self.by_name, self.others)[1])
            self.assertEqual(self.by_name[packet.ZMIJ_WRITE][0]["length"], 945)
            others = {k: v for k, v in self.others.items() if k != 0x5d0e4c0}
            self.assertTrue(packet.bind(self.t, r["start"], c, self.code, self.by_name, others)[1])

    def test_oracle_key_writers(self):
        """ReferenceOracleKey maps: one shared out-of-line key element writer per band, bound only by FDE start."""
        recs = {r['start']: r for r in self.doc['records'] if packet.ORACLE in r['body']}
        self.assertEqual(sorted(recs), sorted(packet.ORACLE_STARTS))
        key = lambda r: [b['va'] for b in r['bindings'] if 'serialize_element' in b['symbol']]
        self.assertEqual({tuple(key(recs[s])) for s in (0x2533cd0, 0x2546240, 0x258c8b0)}, {('0x26095c0',)})
        for r in recs.values():
            self.assertEqual(r['end'] - r['start'], 1864)
            msg = [b for b in r['bindings'] if b['symbol'] == 'anonymous constant']
            self.assertEqual([b['bound'] for b in msg], ['unreachable!() message'])
            c = self.body(r)
            moved = dict(c, relocations=[dict(x, addend=x['addend'] - 1) if x['symbol'] == 'anonymous constant' else x for x in c['relocations']])
            self.assertTrue(packet.bind(self.t, r['start'], moved, self.code, self.by_name, self.others)[1])

    def test_summary_and_registry(self):
        records, s = self.doc['records'], self.doc['summary']
        self.assertEqual((s['windows'], s['bytes']), (len(records), sum(r['end'] - r['start'] for r in records)))
        self.assertEqual(s['raw_equal_bytes'], sum(r['comparison']['raw_equal_bytes'] for r in records))
        ours = {w['id']: w for w in self.live if w['id'].startswith(packet.PREFIX)}
        self.assertEqual(set(ours), {r['id'] for r in records})
        spans = sorted((w['start'], w['end']) for w in self.others.values())
        for r in records:
            self.assertEqual(ours[r['id']]['dependency'], 'vendored-crates')
            self.assertFalse(any(a < r['end'] and r['start'] < b for a, b in spans))
            self.assertFalse(set(r['replaces']) & {w['id'] for w in self.live})


if __name__ == '__main__':
    unittest.main()
