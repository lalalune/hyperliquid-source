"""Static #115 checks of the fixed Action Wire unwind sample (issue #3912)."""
import csv
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-005-i3912-unwind-action-bodies'
SPEC = importlib.util.spec_from_file_location('action_wire_unwind_115', HERE / 'compare.py')
proof = importlib.util.module_from_spec(SPEC)
paths = sys.path.copy()
try:
    SPEC.loader.exec_module(proof)
finally:
    sys.path[:] = paths


class ActionWireUnwind115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = proof.uw.load_target()
        cls.plan = proof.scope()
        proof.target(cls.image, cls.plan)
        cls.data = proof.unpack((HERE / 'objects.bin').read_bytes())
        with (HERE / 'records.tsv').open() as f:
            cls.results = {int(row['va'], 16): row for row in csv.DictReader(f, delimiter='\t')}

    def witness(self, address):
        key = self.data['records'][f'{address:x}']
        src = self.data['witnesses'][key]
        self.assertEqual(proof.digest(proof.canonical(src)), key)
        return src

    def test_fixed_counts_without_a_registry_dependency(self):
        summary = json.loads((HERE / 'results.json').read_bytes())
        self.assertEqual((summary['base'], summary['target']), (proof.BASE, proof.NODE))
        results = summary['scope']['results']
        self.assertEqual((results['tables'], results['lsda_bytes'], results['lsda_padded_bytes']),
                         (1460, 101055, 104168))
        self.assertEqual((results['jump_entries'], results['exact_switches']), (3128, 34))
        rows = [self.results[k] for k, r in self.plan.items() if not r['extra']]
        exact = [r for r in rows if r['result'] == 'equal']
        self.assertEqual(results['equal'], len(exact))
        self.assertEqual(results['equal'], 3741)
        self.assertEqual(sum(int(r['rows']) for r in exact), results['exact_rows'])
        self.assertEqual(sum(int(r['fde_length']) for r in exact), results['exact_fde_bytes'])
        self.assertEqual(sum(int(r['lsda_length']) for r in exact), results['exact_lsda_bytes'])
        self.assertEqual(sum(int(r['protected_calls']) for r in rows), 15762)
        self.assertEqual(sum(int(r['filtered']) for r in rows), 2410)
        for address in (0x2F06FF0, 0x53A3CA0, 0x36C5B00):
            self.assertEqual(self.results[address]['result'], 'equal')
            before = [r[-1] for r in self.data['differences'] if r[:2] == [address, 'padding']]
            self.assertTrue(before)
            for candidate in before:
                frame = self.plan[address]['frame']
                self.assertEqual(proof.placed(self.image, frame, candidate)[0], 'padding')

    def test_original_bodies_and_extras_do_not_overlap(self):
        registered = {a for a, r in self.plan.items() if not r['extra']}
        self.assertEqual(len(registered), 4504)
        self.assertEqual(set(self.plan)-registered, {0x36C3030, 0x36C3180})
        self.assertEqual(set(self.results), set(self.plan))
        self.assertEqual(sum(self.plan[a]['n'] for a in registered), 4329987)
        tables = proof.switches()
        self.assertTrue(set(tables) <= registered)
        for a, (q, distinct) in tables.items():
            self.assertEqual(self.results[a]['result'], 'equal')
            words = proof.struct.unpack('<92i', proof.read(self.image, '.rodata', q, 368))
            self.assertEqual(len(set(words)), distinct)
            self.assertEqual([q+x-a for x in words], self.witness(a)['switch'])
        for a in (0x36C3030, 0x36C3180):
            self.assertEqual(self.results[a]['result'], 'equal')
            self.assertNotIn('switch', self.witness(a))
        self.assertEqual(self.results[0x36C3180]['fde'], '0xe02500')
        self.assertEqual(self.results[0x36C3180]['lsda'], '0x0')

    def test_source_reference_certificates_and_archived_mismatch(self):
        for k in self.data['records']:
            a = int(k, 16)
            src = self.witness(a)
            r = self.plan[a]
            self.assertEqual(proof.blank(r['code'], src['fields']), bytes.fromhex(src['body']))
            self.assertEqual(proof.placed(self.image, r['frame'], src)[0], self.results[a]['result'])
        r = self.plan[0x46D4190]
        start = int(r['offset'])
        archive = proof.archived(r['packet'], r['file'])[start:start+r['n']]
        self.assertEqual(proof.digest(archive), r['source_sha256'])
        self.assertNotIn('46d4190', proof.unpack((HERE / 'fields.bin').read_bytes()))
        self.assertEqual(sum(x != y for x, y in zip(r['code'], archive)), 1133)
        self.assertTrue(any(row[1] == 'padding' for row in self.data['differences']))

    def test_every_byte_of_both_record_formats_matters(self):
        # One zR dispatcher, one zPLR payload with a filter and three alignment bytes.
        for a in (0x36C3180, 0x184B000):
            src = self.witness(a)
            f = self.plan[a]['frame']
            self.assertEqual(proof.placed(self.image, f, src)[0], 'equal')
            if a == 0x184B000:
                self.assertEqual((len(f['lsda']), len(bytes.fromhex(src['lsda']))), (53, 56))
            for field in ('cie', 'fde', 'lsda'):
                raw = bytes.fromhex(src[field])
                for at in range(len(raw)):
                    changed = bytearray(raw)
                    changed[at] ^= 1
                    fake = dict(src, **{field: changed.hex()})
                    try:
                        result = proof.placed(self.image, f, fake)[0]
                    except ValueError:
                        continue
                    self.assertNotEqual(result, 'equal', (hex(a), field, at))

    def test_wrong_unwind_symbols_and_bad_code_fields_are_rejected(self):
        src = self.witness(0x184B000)
        fields = set(map(tuple, src['fields']))
        links = src['exits']
        expected = {at: proof.RESUME if k == 4 else proof.CLEANUP for at, k, _, _ in links}
        self.assertEqual(set(expected.values()), {proof.RESUME, proof.CLEANUP})
        proof.check_links(expected, fields, links)
        for j in range(len(links)):
            for index, value in enumerate((-1, 2, 'panic_cannot_unwind', 0)):
                fake = [item.copy() for item in links]
                fake[j][index] = value
                with self.assertRaises(ValueError):
                    proof.check_links(expected, fields, fake)
        with self.assertRaises(ValueError):
            proof.check_links(expected, fields, links[:-1])
        for rels in ([(1, 2)], [(0, 1)], [(-1, 2)], [(0, 4), (0, 9)]):
            with self.assertRaises(ValueError):
                proof.blank(bytes(4), rels)

    @unittest.skipUnless(importlib.util.find_spec('iced_x86'), 'extended x86-64 instruction replay')
    def test_bad_landing_pc_stack_and_resume_reference_are_rejected(self):
        r = self.plan[0x184B000]
        _, counts = proof.calls(r, self.image)
        self.assertEqual((counts['protected_calls'], counts['filter']), (4, 1))
        self.assertGreater(counts['cleanup_entries'], 0)
        f = r['frame']
        rows = list(f['sites'])
        x, n, _, z = rows[0]
        rows[0] = (x, n, r['n'], z)
        with self.assertRaisesRegex(ValueError, 'LSDA span'):
            proof.calls(dict(r, frame=dict(f, sites=rows)), self.image)
        cfa = bytearray(f['cfa'])
        pos = cfa.index(14, 1+cfa[0])
        cfa[pos+1] ^= 1
        with self.assertRaisesRegex(ValueError, 'rsp CFA'):
            proof.calls(dict(r, frame=dict(f, cfa=bytes(cfa))), self.image)
        for offset in r['exits']:
            code = bytearray(r['code'])
            code[offset] ^= 1
            with self.assertRaises(ValueError):
                proof.calls(dict(r, code=bytes(code)), self.image)


if __name__ == '__main__':
    unittest.main()
