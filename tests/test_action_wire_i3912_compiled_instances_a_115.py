"""The committed decisions about 48 action-wire rows with the body of another window (issue #3912): tables, rows and registry agree."""
import copy
import csv
import hashlib
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = 'research/work-items/RE-010-i3912-action-wire-compiled-instances-a'
PACKET = ROOT / REL
REBUILT = 'right type, body rebuilt without option'
DECISIONS = {'right type', REBUILT, 'wrong instance', 'right code, type of an argument open'}


def table(name):
    with (PACKET / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def defects(functions, blob):
    """Every replaced body is the compiled body with only its recorded four-byte fields filled."""
    out, end = [], 0
    for f in functions:
        a, body, placed = f['address'], bytearray.fromhex(f['compiled']), blob[f['offset']:f['offset'] + f['size']]
        if f['offset'] != end or len(body) != f['size'] or len(placed) != f['size']:
            out.append('extent ' + a)
        end = f['offset'] + f['size']
        if hashlib.sha256(body).hexdigest() != f['compiled_sha256'] or hashlib.sha256(placed).hexdigest() != f['placed_sha256']:
            out.append('digest ' + a)
        for off, *_ in f['fields']:
            if any(body[off:off + 4]):
                out.append('field ' + a)
            body[off:off + 4] = placed[off:off + 4]
        if bytes(body) != placed:
            out.append('body ' + a)
    if end != len(blob):
        out.append('length')
    return out


class ActionWireCompiledInstances(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads((PACKET / 'rows.json').read_text(encoding='utf-8'))['functions']
        cls.blob = (PACKET / 'placed.bin').read_bytes()
        cls.doc = json.loads((PACKET / 'instances.json').read_text(encoding='utf-8'))
        cls.decisions = {r['window']: r for r in table('decisions.tsv')}

    def test_every_reused_body_has_one_decision(self):
        reused = table('reused.tsv')
        self.assertEqual(sum(bool(r['source']) for r in self.decisions.values()), 48)
        self.assertEqual({r['decision'] for r in self.decisions.values()}, DECISIONS)
        self.assertEqual([r['window'] for r in reused], sorted(self.decisions, key=lambda x: int(x, 16)))
        self.assertTrue(all(r['type'] and r['why'] for r in self.decisions.values()))
        self.assertEqual(self.doc['decisions'], {d: sum(r['decision'] == d for r in reused) for d in sorted(DECISIONS)})

    def test_every_wrong_or_rebuilt_row_has_a_body(self):
        wrong = {a for a, r in self.decisions.items() if r['decision'] == 'wrong instance'}
        rebuilt = {a for a, r in self.decisions.items() if r['decision'] == REBUILT}
        self.assertEqual((len(wrong), len(rebuilt)), (9, 8))
        self.assertEqual({f['address'] for f in self.rows}, wrong | rebuilt)
        self.assertEqual(defects(self.rows, self.blob), [])
        wanted = {(a, x.split('=')[0]) for a in wrong for x in self.decisions[a]['witness'].split()}
        self.assertEqual({(a, x) for a, x, _ in self.doc['witnesses']}, wanted)
        self.assertGreaterEqual(len(wanted), 8)

    def test_the_strength_of_each_type_is_stated(self):
        read = {f['address'] for f in self.rows if f['type_evidence'].startswith('read from #115 only')}
        confirmed = {f['address'] for f in self.rows if f['type_evidence'].startswith('confirmed: ')}
        self.assertEqual(read, set(self.doc['replaced rows whose type is read from #115 only']))
        self.assertEqual(len(confirmed), self.doc['replaced rows whose type the compiled body confirms'])
        self.assertEqual((len(read), len(confirmed)), (3, 6))
        same = {f['address'] for f in self.rows if f['type_evidence'] == 'the type of the row did not change'}
        self.assertEqual(same, {a for a, r in self.decisions.items() if r['decision'] == REBUILT})
        self.assertEqual(len(read | confirmed | same), len(self.rows))

    def test_unwind_records_and_builds(self):
        self.assertGreaterEqual(len(self.doc['records']), 60)
        self.assertEqual({r['unwind'] for r in self.doc['records']}, {'equal'})
        self.assertEqual({r['kind'] for r in table('builds.tsv')}, {'plain'})
        log = (PACKET / 'offline.log').read_text(encoding='utf-8')
        controls = json.loads(next(line for line in log.splitlines() if line.startswith('self-test: '))[11:])
        self.assertGreaterEqual(len(controls), 5)
        self.assertTrue(all(n > 0 for n in controls.values()), controls)

    def test_controls(self):
        flipped = bytearray(self.blob)
        flipped[0] ^= 1
        self.assertTrue(defects(self.rows, bytes(flipped)))
        moved = copy.deepcopy(self.rows)
        moved[0]['fields'][0][0] += 1
        self.assertTrue(defects(moved, self.blob))
        self.assertTrue(defects(self.rows[1:], self.blob))

    def test_fields_name_the_recorded_destination(self):
        count = 0
        for f in self.rows:
            for off, kind, _, _, dest, *_ in f['fields']:
                value = struct.unpack_from('<i', self.blob, f['offset'] + off)[0]
                self.assertIn(int(dest, 16) - value - int(f['address'], 16) - off, range(4, 9))  # end of the instruction
                count += 1
        self.assertGreater(count, 90)

    def test_registry_rows_point_here(self):
        top, found = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8')), {}
        starts = {int(f['address'], 16): f for f in self.rows}
        for name in ('placed.bin', 'rows.json'):
            self.assertEqual(top['evidence_sha256'][f'{REL}/{name}'], hashlib.sha256((PACKET / name).read_bytes()).hexdigest())
        for shard in top['shards']:
            text = (ROOT / shard).read_text(encoding='utf-8')
            if REL in text:
                found.update({w['start']: w for w in json.loads(text)['windows'] if w['source']['path'].startswith(REL + '/')})
        self.assertEqual(set(found), set(starts))
        for a, w in found.items():
            f = starts[a]
            self.assertEqual((w['source']['offset'], w['source']['length'], w['source']['body_sha256']), (f['offset'], f['size'], f['placed_sha256']))
            self.assertEqual(w['target_body_sha256'], f['placed_sha256'])
            self.assertEqual(w['prior_candidate']['start'], a)

    def test_manifest(self):
        listed = dict(reversed(line.split('  ', 1)) for line in (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual(set(listed), files - {'MANIFEST.sha256'})
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
