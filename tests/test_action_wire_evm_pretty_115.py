"""Node #115 RE-005 #3912. Whole JSON payloads and tagged serializers."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT/'research/work-items/RE-005-i3912-action-evm-pretty'
spec = importlib.util.spec_from_file_location('action_evm_pretty', HERE/'verify.py')
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class PrettyPayload(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = proof.audit.Image(proof.alt.NODE.read_bytes())
        cls.obj = json.loads((HERE/'compiler.json').read_bytes())
        cls.rels = proof.dynamic(cls.img)
        cls.report = proof.analyze(cls.img, cls.obj)

    def test_whole_paths(self):
        self.assertEqual(self.report, json.loads((HERE/'comparison.json').read_bytes()))
        total = self.report['total']
        self.assertEqual((total['raw_equal_windows'], total['relocation_qualified_windows']), (0, 6))
        self.assertEqual((total['raw_equal_bytes'], total['bytes']), (3657, 4074))
        self.assertEqual((total['equal_non_relocation_bytes'], total['non_relocation_bytes']), (3642, 3642))
        for r in self.report['rows']:
            counts = (574, 11, 5) if r['role'] == 'payload' else (784, 12, 8)
            self.assertEqual((r['end'] - r['start'], len(r['sites']), len(r['data'])), counts)
            self.assertFalse(any(s['result'] in proof.audit.FAIL for s in r['sites']))
        for r in self.report['context']:
            self.assertEqual(r['key']['observed']['equal_non_relocation_bytes'], 480)
        self.assertEqual([(r['size'], r['target_size']) for r in self.report['unequal_extents']],
                         [(570, 574), (515, 520), (228, 235), (510, 784), (228, 235), (586, 574)])

    def test_registry_charges_shared_code_separately(self):
        shard = json.loads((ROOT/'research/byte-windows/fp-action-wire.json').read_bytes())
        evidence = str((HERE/'comparison.json').relative_to(ROOT))
        def find_orig(w):
            cur = w
            while isinstance(cur, dict):
                if cur.get('evidence') == evidence:
                    return cur
                cur = cur.get('prior_candidate')
            return None
        windows = [(w, find_orig(w)) for w in shard['windows'] if find_orig(w) is not None]
        self.assertEqual(len(windows), 6)
        for r in self.report['rows']:
            role = r['role']
            (w, orig), = [(w, o) for w, o in windows if w['target'] == 'node115' and w['start'] == r['start']]
            self.assertEqual(w.get('dependency'), 'vendored-crates' if role == 'tagged' else None)
            self.assertEqual(w['target_body_sha256'], r['target_body_sha256'])
            self.assertEqual(w['end'], r['end'])
            self.assertEqual(orig['source']['body_sha256'], proof.BODIES[role])
            self.assertEqual(orig['source']['offset'], 0)
            file = ROOT/orig['source']['path']
            self.assertEqual(file, HERE/(role+'.hex'))
            self.assertEqual(bytes.fromhex(file.read_text(encoding='utf-8')), proof.validate(role, self.obj[role]))
            self.assertEqual(ROOT/orig['relocations']['path'], HERE/'compiler.json')
            self.assertEqual(orig['relocations']['pointer'], [role, 'fields'])
            self.assertEqual('reused for an additional' in orig['source_kind'], r['start'] != proof.PATHS[0][role])

    def test_compiler_fields_and_source_integrity(self):
        for role in proof.BODIES:
            obj = copy.deepcopy(self.obj[role])
            obj['body'] = 'ff' + obj['body'][2:]
            with self.assertRaisesRegex(ValueError, 'compiler body'):
                proof.validate(role, obj)
            for i in range(len(obj['fields'])):
                for what in ('fields', 'refers'):
                    obj = copy.deepcopy(self.obj[role])
                    if what == 'fields':
                        obj['fields'][i]['offset'] += 1
                    else:
                        obj['refers'][i][1] = None
                    with self.assertRaisesRegex(ValueError, 'fields or referents'):
                        proof.validate(role, obj)

    def changed(self, address):
        image = copy.copy(self.img)

        def at(va, length):
            data = self.img.at(va, length)
            i = address - va
            if 0 <= i < len(data):
                return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]
            return data

        image.at = at
        return image

    def test_corrupt_fixed_and_masked_bytes(self):
        for path in proof.PATHS:
            for role in proof.BODIES:
                start = path[role]
                with self.assertRaisesRegex(ValueError, 'fixed byte'):
                    proof.check(self.changed(start), self.rels, self.obj, path, role)
                for f in self.obj[role]['fields']:
                    with self.subTest(start=hex(start), offset=f['offset']):
                        img = self.changed(start+f['offset'])
                        with self.assertRaisesRegex(ValueError, 'literal|location|GOT|direct call'):
                            proof.check(img, self.rels, self.obj, path, role)

    def test_data_beyond_the_displacements(self):
        path = proof.PATHS[0]
        for off, delta in [(49, 15), (57, 0), (606, 16), (761, 20), (774, 16)]:
            addr = self.img.operand(path['tagged'], off)
            with self.assertRaisesRegex(ValueError, 'literal|location'):
                proof.check(self.changed(addr+delta), self.rels, self.obj, path, 'tagged')
        for slot, _, _ in proof.SLOTS.values():
            rels = self.rels.copy()
            rels[slot] = 0
            role = 'tagged' if slot == 0x64df520 else 'payload'
            with self.assertRaisesRegex(ValueError, 'GOT slot'):
                proof.check(self.img, rels, self.obj, path, role)

    def test_callee_reuse_requires_equivalence(self):
        for path in proof.PATHS[1:]:
            for role in ('tagged', 'key', 'writer', 'reserve'):
                with self.assertRaisesRegex(ValueError, 'different callee'):
                    proof.check(self.changed(path[role]), self.rels, self.obj, path, 'payload')


if __name__ == '__main__':
    unittest.main()
