"""The committed decisions about the fees and transport bodies that were compiled for another function (issues #3913, #3911): tables, rows and registry agree."""
import collections
import copy
import csv
import hashlib
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = 'research/work-items/RE-004-i3913-fees-transport-compiled-instances'
PACKET = ROOT / REL
OPEN = 'wrong instance, not replaced yet'
DECISIONS = {'right type', 'wrong instance', OPEN}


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


class CompiledInstances(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads((PACKET / 'rows.json').read_text())['functions']
        cls.blob = (PACKET / 'placed.bin').read_bytes()
        cls.doc = json.loads((PACKET / 'instances.json').read_text())
        cls.decisions = {r['window']: r for r in table('decisions.tsv')}

    def test_every_reused_body_has_one_decision(self):
        reused = table('reused.tsv')
        self.assertEqual(len(self.decisions), 23)
        self.assertEqual({a for a, r in self.decisions.items() if r['decision'] == OPEN}, {'0x1d935a0', '0x2d4e520'})
        self.assertEqual({r['decision'] for r in self.decisions.values()}, DECISIONS)
        self.assertEqual([r['window'] for r in reused], sorted(self.decisions, key=lambda x: int(x, 16)))
        self.assertTrue(all(r['type'] and r['why'] for r in self.decisions.values()))
        self.assertEqual(self.doc['decisions'], {d: sum(r['decision'] == d for r in reused) for d in sorted(DECISIONS)})

    def test_every_wrong_instance_has_a_right_body(self):
        wrong = {a for a, r in self.decisions.items() if r['decision'] == 'wrong instance'}
        self.assertEqual({f['address'] for f in self.rows}, wrong)
        self.assertEqual(defects(self.rows, self.blob), [])
        wanted = {(a, x.split('=')[0]) for a in wrong for x in self.decisions[a]['witness'].split()}
        self.assertEqual({(a, x) for a, x, _ in self.doc['witnesses']}, wanted)

    def test_the_strength_of_each_type_is_stated(self):
        read = {f['address'] for f in self.rows if f['type_evidence'].startswith('read from #115 only')}
        confirmed = {f['address'] for f in self.rows if f['type_evidence'].startswith('confirmed: ')}
        self.assertEqual(read, set(self.doc['replaced rows whose type is read from #115 only']))
        self.assertEqual(len(confirmed), self.doc['replaced rows whose type the compiled body confirms'])
        self.assertEqual((len(read), len(confirmed)), (0, 3))
        self.assertEqual(len(read | confirmed), len(self.rows))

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
        self.assertEqual(count, 15)

    def test_registry_rows_point_here(self):
        top, found = json.loads((ROOT / 'research/byte-windows.json').read_text()), {}
        starts = {int(f['address'], 16): f for f in self.rows}
        for name in ('placed.bin', 'rows.json'):
            self.assertEqual(top['evidence_sha256'][f'{REL}/{name}'], hashlib.sha256((PACKET / name).read_bytes()).hexdigest())
        for shard in top['shards']:
            text = (ROOT / shard).read_text()
            if REL in text:
                for w in json.loads(text)['windows']:
                    if w['start'] in starts and w['target'] == 'node115':
                        self.assertEqual(w['target_body_sha256'], starts[w['start']]['placed_sha256'])
                        while w and not w['source']['path'].startswith(REL + '/'):  # a later body may stand on top
                            w = w.get('prior_candidate')
                        found[w['start']] = w
        self.assertEqual(set(found), set(starts))
        for a, w in found.items():
            f = starts[a]
            self.assertEqual((w['source']['offset'], w['source']['length'], w['source']['body_sha256']), (f['offset'], f['size'], f['placed_sha256']))
            self.assertEqual((w['target_body_sha256'], w['prior_candidate']['start']), (f['placed_sha256'], a))
            self.assertEqual([w.get(k) for k in ('id', 'component', 'dependency', 'end')], [w['prior_candidate'].get(k) for k in ('id', 'component', 'dependency', 'end')])

    def test_the_46_fields_have_a_content_or_are_open(self):
        rows = table('fields46.tsv')
        source = json.loads((ROOT / 'research/work-items/RE-004-node115-agy-fees-relocation-fields/records.json').read_text())['records']
        self.assertEqual([(int(r['window'], 16), int(r['field']), r['destination']) for r in rows], [(s['start'], f['offset'], f['destination']) for s in source for f in s['fields']])
        self.assertEqual(collections.Counter(r['result'] for r in rows), {'equal': 33, 'equal body': 4, 'name only': 5, 'open': 4})
        self.assertEqual({r['window'] for r in rows if r['result'] == 'open'}, {'0x3674670'})

    def test_manifest(self):
        listed = dict(reversed(line.split('  ', 1)) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual(set(listed), files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-fees-transport-compiled-instances/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'builds.tsv', 'capture.py', 'decisions.tsv', 'fields46.py', 'fields46.tsv', 'graph.json.xz', 'harness/decode/Cargo.lock', 'harness/decode/Cargo.toml.in', 'harness/decode/src/alloc.rs', 'harness/decode/src/main.rs', 'harness/drops/Cargo.lock', 'harness/drops/Cargo.toml.in', 'harness/drops/bin/Cargo.toml', 'harness/drops/bin/src/alloc.rs', 'harness/drops/bin/src/main.rs', 'harness/drops/lib/Cargo.toml', 'harness/drops/lib/src/lib.rs', 'harness/encode/Cargo.lock', 'harness/encode/Cargo.toml.in', 'harness/encode/src/alloc.rs', 'harness/encode/src/l1_map.rs', 'harness/encode/src/main.rs', 'harness/encode/src/referrals.rs', 'harness/json/Cargo.lock', 'harness/json/Cargo.toml.in', 'harness/json/src/alloc.rs', 'harness/json/src/main.rs', 'harness/report/Cargo.lock', 'harness/report/Cargo.toml.in', 'harness/report/base/Cargo.toml', 'harness/report/base/src/lib.rs', 'harness/report/base/src/metrics.rs', 'harness/report/base/src/records.rs', 'harness/report/bin/Cargo.toml', 'harness/report/bin/src/alloc.rs', 'harness/report/bin/src/main.rs', 'instances.json', 'instances.py', 'judge.py', 'link.sh', 'offline.log', 'placed.bin', 'reused.tsv', 'rows.json'])
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
