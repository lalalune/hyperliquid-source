"""Client cache unwind owner order, including masked wrong-destination controls."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-012-node115-runtime-high-cache-pair'
spec = importlib.util.spec_from_file_location('cache_pair_verify', PACKET/'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class CachePair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET/'records.json').read_text())
        data = v.w.TARGET.read_bytes()
        assert v.sha(data) == cls.doc['target_sha256']
        cls.node = v.w.Image(data)
        cls.row, = cls.doc['records']
        cls.target = cls.node.read('.text', v.START, v.SIZE)
        cls.source = (PACKET/'bodies.bin').read_bytes()

    def test_artifacts_and_unmodified_source(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-runtime-high-cache-pair/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/src/lib.rs', 'model/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET/'MANIFEST.sha256').read_text().splitlines():
            digest, file = line.split('  ')
            self.assertEqual(hashlib.sha256((PACKET/file).read_bytes()).hexdigest(), digest)
        self.assertNotIn('registry+', (PACKET/'model/Cargo.lock').read_text())
        self.assertEqual(v.sha(self.source), self.row['source_body_sha256'])
        self.assertEqual(v.sha(self.target), self.row['target_body_sha256'])
        result = v.w.compare(self.source, self.target, self.row['relocations'])
        self.assertEqual(result['equal_non_relocation_bytes'], 81)
        self.assertTrue(result['relocation_qualified'])
        for field in self.row['relocations']:
            self.assertEqual(v.w.dest(self.source, self.row['source_frame']['start'], field['offset']),
                             field['source_operand'])
        self.assertEqual(self.doc['controls']['byte_mutations'], 194)
        self.assertNotEqual(self.doc['controls']['swapped']['bytes'], v.SIZE)
        self.assertEqual(self.doc['controls']['swapped']['rejection'], 'pair symbol size')

    def test_real_target_destinations_on_both_sides(self):
        syms = {r['role']: SimpleNamespace(name=r['symbol']) for r in self.row['relocations']}
        fields = {r['offset']: (r['kind'], r['addend'], r['symbol']) for r in self.row['relocations']}
        def check(left, right, f=fields):
            return v.validate(left, right, self.node, self.node, v.START, syms, v.nv.VA, f)
        self.assertTrue(check(self.target, self.target)[1]['relocation_qualified'])
        # Every Arc field can be pointed at the other Arc type without changing masked bytes.
        for field in self.row['relocations'][:3]:
            off = field['offset']
            slot = 0x64e4fa0 if field['role'] == 'body' else 0x64e4f98
            changed = bytearray(self.target)
            struct.pack_into('<i', changed, off, slot-v.START-off-4)
            self.assertTrue(v.w.compare(changed, self.target, self.row['relocations'])['relocation_qualified'])
            for left, right in [(changed, self.target), (self.target, changed)]:
                with self.assertRaisesRegex(ValueError, 'wrong GOT destination'):
                    check(left, right)
        for off, (kind, addend, name) in fields.items():
            with self.assertRaisesRegex(ValueError, 'kind/addend'):
                check(self.target, self.target, {**fields, off: (2, addend, name)})

    def test_unwind_and_caller(self):
        frame = v.frame(self.node, v.START)
        self.assertEqual(frame['lsda_bytes'], 'ffff010810093f0019480000')
        self.assertEqual(frame['cfi'], self.row['source_frame']['cfi'])
        self.assertEqual(v.caller(self.node), self.doc['caller'])
        self.assertEqual([(r['role'], r['bytes']) for r in self.doc['uncredited_callees']],
                         [('body', 160), ('rows', 155), ('bytes', 57)])

    def test_disjoint_registration_and_pins(self):
        registry = json.loads((ROOT/'research/byte-windows.json').read_text())
        shard = json.loads((ROOT/'research/byte-windows/fp-node-runtime.json').read_text())
        selected = [r for r in registry['windows'] + shard['windows'] if r['start'] < v.START+v.SIZE and v.START < r['end']]
        row, = selected
        self.assertEqual((row['start'], row['end']), (v.START, v.START+v.SIZE))
        self.assertGreaterEqual(v.START, 0x4fac710)
        self.assertEqual(row['id'], 'node115-fp-re008-arc-pair-drop-5a51340')
        self.assertEqual(row['component'], 'consensus')
        for path in (row['evidence'], row['source']['path']):
            self.assertEqual(v.sha((ROOT/path).read_bytes()), registry['evidence_sha256'][path])
