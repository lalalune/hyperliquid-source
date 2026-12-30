"""The committed decisions about the bridge bodies that were compiled for another function (issue #3917): tables, rows and registry agree."""
import copy
import csv
import hashlib
import importlib.util
import json
import re
import struct
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = 'research/work-items/RE-011-i3917-bridge-compiled-instances'
PACKET = ROOT / REL
DECISIONS = {'right type', 'wrong instance', 'edited library, not decided here', 'not a bridge type'}

REFUSED = '''0x1e0da40 0x25eb4b0 0x25eb4d0 0x292c850 0x292ce10 0x292d4d0 0x292d8d0 0x292d990 0x2decb90 0x301b5a0 0x301f8b0 0x34a6790 0x34a76d0 0x36d5a80
    0x36d85a0 0x3cfff90 0x3d02a90 0x3d57190 0x3d8bc80 0x44dbfd0 0x44dc2d0 0x44dc6d0 0x44dc930 0x44dca10 0x44dca70 0x44dcc90 0x4532890
    0x4532de0 0x4df1300 0x53d5890 0x53d6350 0x5b09090 0x5b09230 0x5b09250 0x5b09290 0x5b09450'''.split()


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
        self.assertGreaterEqual(sum(bool(r['source']) for r in self.decisions.values()), 72)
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
        self.assertGreater(len(wanted), 20)

    def test_the_strength_of_each_type_is_stated(self):
        read = {f['address'] for f in self.rows if f['type_evidence'].startswith('read from #115 only')}
        confirmed = {f['address'] for f in self.rows if f['type_evidence'].startswith('confirmed: ')}
        self.assertEqual(read, set(self.doc['replaced rows whose type is read from #115 only']))
        self.assertEqual(len(confirmed), self.doc['replaced rows whose type the compiled body confirms'])
        self.assertEqual((len(read), len(confirmed)), (8, 10))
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
        self.assertGreater(count, 90)

    def test_registry_rows_point_here(self):
        top, found = json.loads((ROOT / 'research/byte-windows.json').read_text()), {}
        starts = {int(f['address'], 16): f for f in self.rows}
        for name in ('placed.bin', 'rows.json'):
            self.assertEqual(top['evidence_sha256'][f'{REL}/{name}'], hashlib.sha256((PACKET / name).read_bytes()).hexdigest())
        for shard in top['shards']:
            text = (ROOT / shard).read_text()
            if REL in text:
                found.update({w['start']: w for w in json.loads(text)['windows'] if w['source']['path'].startswith(REL + '/')})
        self.assertEqual(set(found), set(starts))
        for a, w in found.items():
            f = starts[a]
            self.assertEqual((w['source']['offset'], w['source']['length'], w['source']['body_sha256']), (f['offset'], f['size'], f['placed_sha256']))
            self.assertEqual(w['target_body_sha256'], f['placed_sha256'])
            self.assertEqual(w['prior_candidate']['start'], a)

    def test_the_counts_add_up_and_leave_out_other_types(self):
        fields, below, left = (self.doc[k] for k in ('fields that had only their type', 'what lies below these compiled operands', 'why the rest keeps only it'))
        self.assertEqual(sum(below.values()), fields['the compiled operand means the same'])
        self.assertEqual(sum(left.values()), fields['still only the type'])
        self.assertNotIn('no difference found, but a callee below was not followed', below)  # the capture is not cut off
        records = {r['window']: r for r in self.doc['records']}
        refused = self.doc['of these compiled for another type or text than #115 has']
        self.assertEqual(refused, [a for a, r in records.items() if r['refused']])
        self.assertEqual(refused, REFUSED)
        for f in self.rows:
            self.assertEqual(records[f['address']]['refused'], '')

    def test_types_refuse_the_other_trackers(self):
        rows, seen = table('types.tsv'), set()
        for r in rows:
            here = set(r['addresses'].split())
            self.assertTrue(here and r['ground'] and not here & seen, r['type'])
            seen |= here
        self.assertGreater(len(seen), 60)
        votes = {r['type'].split(':')[0]: r['right'] for r in rows if 'UniqueKeyState' in r['type']}
        symbol = {'withdrawal_signatures': 'UniqueKeyState<WithdrawalVote, Validator, NoVoter, Signature>', 'deposit_votes': 'UniqueKeyState<UserUsd, Validator, CValidator, ()>',
                  'withdrawal_finalized_votes': 'UniqueKeyState<Hash32, Validator, NoVoter, ()>', 'validator_set_signatures': 'UniqueKeyState$LT$$LP$$RP$, Validator, NoVoter, Signature>',
                  'validator_set_finalized_votes': 'UniqueKeyState$LT$$LP$$RP$, Validator, NoVoter, ()>'}
        for kind in symbol:
            self.assertEqual([k for k in symbol if re.search(votes[kind], symbol[k])], [kind])

    def test_every_control_ran(self):
        line = next(x for x in (PACKET / 'offline.log').read_text().splitlines() if x.startswith('self-test: '))
        counts = json.loads(line.split(': ', 1)[1])
        for control in ('moved operand refused', 'old instance refused where the right one is equal', 'changed instruction refused', 'changed callee noticed',
                        'two operands, one callee with a difference below: both noticed', 'callee of equal code for another type refused'):
            self.assertGreater(counts.get(control, 0), 0, control)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-compiled-instances/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'builds.tsv', 'capture.py', 'decisions.tsv', 'graph.json.xz', 'harness/drops/Cargo.lock', 'harness/drops/Cargo.toml.in', 'harness/drops/bin/Cargo.toml', 'harness/drops/bin/src/main.rs', 'harness/drops/lib/Cargo.toml', 'harness/drops/lib/src/lib.rs', 'harness/json/Cargo.lock', 'harness/json/Cargo.toml.in', 'harness/json/src/alloc.rs', 'harness/json/src/main.rs', 'harness/writers/Cargo.lock', 'harness/writers/Cargo.toml.in', 'harness/writers/base/Cargo.toml', 'harness/writers/base/src/l1_map.rs', 'harness/writers/base/src/lib.rs', 'harness/writers/src/lib.rs', 'harness/writers/src/main.rs', 'instances.json', 'instances.py', 'judge.py', 'link.sh', 'offline.log', 'placed.bin', 'reused.tsv', 'rows.json', 'types.tsv'])
        listed = dict(reversed(line.split('  ', 1)) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual(set(listed), files - {'MANIFEST.sha256'})
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


def judge():
    """judge.py of the packet with a stand-in for its reader of #115: functions are rows of `call rel32` and one last byte."""
    capture, before = types.ModuleType('capture'), sys.modules.get('capture')
    capture.engine = types.SimpleNamespace(decode=lambda code, a: ({o: ('branch', o + 4, 0) for o in range(1, len(code) - 1, 5)}, []))
    capture.digest = lambda body, holes: bytes(0 if any(lo <= i < hi for lo, hi in holes) else b for i, b in enumerate(body)).hex()
    sys.modules['capture'] = capture
    try:
        spec = importlib.util.spec_from_file_location('compiled_instances_judge', PACKET / 'judge.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop('capture')
        if before is not None:
            sys.modules['capture'] = before
    return module


class Node:
    """`top` calls `twice` two times, `twice` calls `leaf`."""
    top, twice, leaf = 0x1000, 0x2000, 0x3000
    got, plt = {}, {}

    def __init__(self):
        self.code = {a: b''.join(b'\xe8' + struct.pack('<i', to - (a + 5 * i + 5)) for i, to in enumerate(calls)) + last
                     for a, calls, last in ((self.top, (self.twice, self.twice), b'\xc3'), (self.twice, (self.leaf,), b'\xc3'), (self.leaf, (), b'\x90\xc3'))}
        self.starts = {a: len(c) for a, c in self.code.items()}

    def section(self, va):
        return '.text'

    def read(self, a, n):
        return self.code[a][:n]

    def compiled(self, leaf=b'\x90\xc3', leaf_name='drop<Votes<Signature>>'):
        """The functions of a build: the same code, except for what the caller changes in the last function."""
        def node(name, a, calls):
            holes = [(5 * i + 1, 5 * i + 5) for i in range(len(calls))]
            zero = bytearray(self.code[a])
            for lo, hi in holes:
                zero[lo:hi] = bytes(4)
            return [name, len(zero), holes, zero.hex(), [[lo, 4, ['fn', n]] for (lo, _), n in zip(holes, calls)]]
        return [node('top', self.top, (1, 1)), node('twice', self.twice, (2,)), [leaf_name, len(leaf), [], leaf.hex(), []]]


class EveryOperandByItself(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.j = judge()

    def walk(self, nodes, kinds=()):
        return self.j.Walk(Node(), nodes, kinds).walk(0, Node.top)

    def test_equal_everywhere(self):
        rows = self.walk(Node().compiled())
        self.assertEqual([(x.offset, x.verdict, x.deep, len(x.stop)) for x in rows], [(1, 'equal', [], 0), (6, 'equal', [], 0)])

    def test_two_operands_call_the_same_differing_function(self):
        rows = self.walk(Node().compiled(leaf=b'\x91\xc3'))
        self.assertEqual([x.verdict for x in rows], ['equal', 'equal'])
        self.assertEqual([[d[:2] for d in self.j.contradicted(x)] for x in rows], [[((1, 1), self.j.BODY)], [((6, 1), self.j.BODY)]])

    def test_equal_code_of_another_type_does_not_count(self):
        kinds = {Node.leaf: [('Votes<Signature>', 'Signature', 'Votes')]}
        for name, wrong in (('drop<Votes<Signature>>', 0), ('drop<Votes<()>>', 1), ('no type in this symbol', 0)):
            rows = self.walk(Node().compiled(leaf_name=name), kinds)
            self.assertEqual([len(self.j.refuted(x)) for x in rows], [wrong, wrong], name)
        self.assertEqual([len(self.j.refuted(x)) for x in self.walk(Node().compiled(leaf_name='drop<Votes<()>>'))], [0, 0])

    def test_a_callee_without_operands_is_not_followed(self):
        nodes = Node().compiled()
        nodes[1][4] = None
        self.assertEqual([len(x.stop) for x in self.walk(nodes)], [1, 1])


if __name__ == '__main__':
    unittest.main()
