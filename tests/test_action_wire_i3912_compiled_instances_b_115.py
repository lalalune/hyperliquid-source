"""The decisions about 44 action-wire bodies that were compiled for another function (issue #3912, half b): tables, bodies and registry agree."""
import copy
import csv
import hashlib
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = 'research/work-items/RE-010-i3912-action-wire-compiled-instances-b'
PACKET = ROOT / REL


def table(name):
    with (PACKET / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def defects(functions, blob):
    """Every new body is the compiled body with only its recorded four-byte fields filled, and each field reaches its destination."""
    out, end = [], 0
    for f in functions:
        a, body, placed = f['address'], bytearray.fromhex(f['compiled']), blob[f['offset']:f['offset'] + f['size']]
        if f['offset'] != end or len(body) != f['size'] or len(placed) != f['size']:
            out.append('extent ' + a)
        end = f['offset'] + f['size']
        if hashlib.sha256(body).hexdigest() != f['compiled_sha256'] or hashlib.sha256(placed).hexdigest() != f['placed_sha256']:
            out.append('digest ' + a)
        for off, kind, symbol, addend, destination, *_ in f['fields']:
            if any(body[off:off + 4]):
                out.append('field ' + a)
            body[off:off + 4] = placed[off:off + 4]
            tail = int(destination, 16) - int(a, 16) - off - 4 - struct.unpack('<i', placed[off:off + 4])[0]
            if tail not in (0, 1, 2, 4):
                out.append('destination ' + a)
        if bytes(body) != placed:
            out.append('body ' + a)
    if end != len(blob):
        out.append('length')
    return out


class CompiledInstancesB(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads((PACKET / 'rows.json').read_text())['functions']
        cls.blob = (PACKET / 'placed.bin').read_bytes()
        cls.doc = json.loads((PACKET / 'instances.json').read_text())
        cls.decisions = {r['window']: r for r in table('decisions.tsv')}
        cls.found = {r['window']: r for r in cls.doc['records']}

    def test_every_row_has_one_decision_with_its_reason(self):
        self.assertEqual(len(self.decisions), 44)
        self.assertEqual({r['decision'] for r in self.decisions.values()}, {'right type', 'wrong instance'})
        self.assertTrue(all(r['type'] and r['why'] for r in self.decisions.values()))
        self.assertEqual(set(self.found), set(self.decisions))
        for a, r in self.found.items():
            self.assertTrue(r['places that tell the two windows apart'], a)
            self.assertEqual(r['decision'], self.decisions[a]['decision'], a)

    def test_every_wrong_instance_has_a_body_of_the_right_type(self):
        new = {a for a, r in self.decisions.items() if r['row'] == 'new body'}
        wrong = {a for a, r in self.decisions.items() if r['decision'] == 'wrong instance'}
        self.assertEqual(len(wrong), 10)
        self.assertLessEqual(wrong, new)
        self.assertEqual({f['address'] for f in self.rows}, new)
        self.assertEqual(defects(self.rows, self.blob), [])
        for a in wrong:
            self.assertRegex(self.found[a]['evidence'], '^confirmed: .*where the (old body does not|source window has something else)$')

    def test_confirmed_means_an_equal_place(self):
        for a, r in self.found.items():
            places = {p[4] for p in r['places that tell the two windows apart']}
            if r['evidence'].startswith('confirmed: '):
                self.assertIn('equal', places, a)
            elif r['evidence'].startswith('callee confirmed: '):
                self.assertIn('another compiled form of the same function', places, a)
            else:
                self.assertEqual(r['evidence'], 'read from #115 only', a)
                self.assertFalse(places & {'equal', 'another compiled form of the same function'}, a)

    def test_unwind_records_are_equal(self):
        compiled = [r for r in self.found.values() if 'build' in r]
        self.assertGreater(len(compiled), 30)
        self.assertEqual({r['unwind record'] for r in compiled}, {'equal'})
        for r in compiled:  # the whole call tree was followed and names nothing that #115 does not have
            self.assertEqual((r['another text, table or constant below'], r['operands with a callee that was not followed']), ([], []), r['window'])

    def test_changed_bodies_are_found(self):
        for name, change in (('digest', lambda f: f.update(compiled='00' + f['compiled'][2:])),
                             ('destination', lambda f: f['fields'][0].__setitem__(4, '0x1000')),
                             ('extent', lambda f: f.update(offset=f['offset'] + 1))):
            rows = copy.deepcopy(self.rows)
            change(rows[0])
            self.assertTrue(any(d.startswith(name) for d in defects(rows, self.blob)), name)
        self.assertTrue(defects(self.rows, b'\x00' + self.blob[1:]))

    def test_registry_uses_the_bodies(self):
        index = json.loads((ROOT / 'research/byte-windows.json').read_text())
        for name in ('placed.bin', 'rows.json'):
            self.assertEqual(index['evidence_sha256'][REL + '/' + name], hashlib.sha256((PACKET / name).read_bytes()).hexdigest())
        want, seen = {int(f['address'], 16): f for f in self.rows}, set()
        for shard in index['shards']:
            text = (ROOT / shard).read_text()
            if REL not in text:
                continue
            for w in json.loads(text)['windows']:
                f = want.get(w['start'])
                while f and w and not w['source']['path'].startswith(REL):  # a later packet may have replaced the row
                    w = w.get('prior_candidate')
                if f is None or w is None:
                    continue
                seen.add(w['start'])
                self.assertEqual(w['id'], w['prior_candidate']['id'])
                self.assertEqual((w['source']['offset'], w['source']['length'], w['source']['body_sha256']), (f['offset'], f['size'], f['placed_sha256']))
                self.assertEqual(w['target_body_sha256'], f['placed_sha256'])
                self.assertEqual(w['prior_candidate']['start'], w['start'])
        self.assertEqual(seen, set(want))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-i3912-action-wire-compiled-instances-b/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'builds.tsv', 'capture.py', 'decisions.tsv', 'graph.json.xz', 'harness/readers/Cargo.lock', 'harness/readers/Cargo.toml.in', 'harness/readers/readers/Cargo.toml.in', 'harness/readers/readers/src/lib.rs', 'harness/readers/src/bin/direct.rs', 'harness/readers/src/main.rs', 'harness/writers/Cargo.lock', 'harness/writers/Cargo.toml.in', 'harness/writers/src/bin/compact.rs', 'harness/writers/src/bin/containers.rs', 'harness/writers/src/bin/containers2.rs', 'harness/writers/src/bin/direct.rs', 'harness/writers/src/bin/extra_writers.rs', 'harness/writers/src/bin/indented.rs', 'harness/writers/src/bin/named.rs', 'harness/writers/src/bin/owned.rs', 'harness/writers/src/bin/pretty.rs', 'harness/writers/src/bin/sd_only.rs', 'harness/writers/src/bin/shared.rs', 'harness/writers/src/bin/vg_only.rs', 'harness/writers/src/bin/wide.rs', 'harness/writers/src/main.rs', 'instances.json', 'instances.py', 'judge.py', 'link.sh', 'offline.log', 'pairs.py', 'placed.bin', 'reused.tsv', 'rows.json'])
        listed = {}
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            listed[name.lstrip('*./')] = digest
        for name in ('instances.py', 'judge.py', 'capture.py', 'pairs.py', 'decisions.tsv', 'builds.tsv', 'graph.json.xz', 'instances.json', 'reused.tsv', 'placed.bin', 'rows.json'):
            self.assertEqual(listed[name], hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), name)


if __name__ == '__main__':
    unittest.main()
