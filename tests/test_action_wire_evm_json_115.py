"""The EVM JSON value writer and three specific incoming Action paths in #115."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT/'research/work-items/RE-005-i3912-action-evm-json'
spec = importlib.util.spec_from_file_location('action_evm_text', HERE/'verify.py')
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class EvmJsonWriter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = proof.audit.Image(proof.alt.NODE.read_bytes())
        cls.obj = json.loads((HERE/'compiler.json').read_bytes())
        cls.report = proof.analyze(cls.img, cls.obj)

    def test_full_replay(self):
        self.assertEqual(self.report, json.loads((HERE/'comparison.json').read_bytes()))
        total = self.report['total']
        self.assertEqual((total['raw_equal_windows'], total['relocation_qualified_windows']), (0, 3))
        self.assertEqual((total['raw_equal_bytes'], total['bytes']), (625, 705))
        self.assertEqual((total['equal_non_relocation_bytes'], total['non_relocation_bytes']), (621, 621))
        for i, r in enumerate(self.report['rows']):
            self.assertEqual(len(r['sites']), 7)
            self.assertEqual(sum(s['result'] == 'same-address' for s in r['sites']), 3 if i else 7)
            self.assertEqual(len(r['control']['non_relocation_difference_offsets']), 20)

    def test_only_unplaced_shared_records(self):
        writer = self.obj['writer']
        body = bytes.fromhex((HERE/'writer.hex').read_text(encoding='utf-8'))
        self.assertEqual(body, proof.validate(writer))
        shard = json.loads((ROOT/'research/byte-windows/fp-action-wire.json').read_bytes())
        for r in self.report['rows']:
            w, = [w for w in shard['windows'] if w['target'] == 'node115' and w['start'] == r['start']]
            self.assertEqual(w['dependency'], 'vendored-crates')
            self.assertEqual(w['target_body_sha256'], r['target_body_sha256'])
            self.assertEqual(w['end'], r['end'])
            orig = w
            while isinstance(orig, dict) and ROOT/orig['source']['path'] != HERE/'writer.hex' and 'prior_candidate' in orig:
                orig = orig['prior_candidate']
            self.assertEqual(orig['source']['body_sha256'], proof.digest(body))
            self.assertEqual(ROOT/orig['source']['path'], HERE/'writer.hex')
            self.assertEqual(orig['source']['offset'], 0)
            self.assertEqual(ROOT/orig['relocations']['path'], HERE/'compiler.json')
            self.assertEqual(orig['relocations']['pointer'], ['writer', 'fields'])
            self.assertEqual('reused for an additional' in orig['source_kind'], r['start'] != proof.CANONICAL)

    def test_bad_relocation_or_helper_name(self):
        for i in range(7):
            alt = copy.deepcopy(self.obj['writer'])
            alt['fields'][i]['offset'] += 1
            with self.assertRaisesRegex(ValueError, 'fields'):
                proof.validate(alt)
            alt = copy.deepcopy(self.obj['writer'])
            alt['symbols'][i] += 'x'
            with self.assertRaisesRegex(ValueError, 'symbol'):
                proof.validate(alt)

    def changed(self, address):
        image = copy.copy(self.img)
        data = bytearray(image.data)
        section, = [s for s in image.sections if s['name'] == '.text']
        data[section['offset'] + address - section['address']] ^= 1
        image.data = data
        return image

    def test_tag_call_and_slice_corruption(self):
        for p, a, w in proof.EDGES:
            for where in (p+6625, p+6652, a+104, a+177, a+189):
                with self.assertRaisesRegex(ValueError, 'literal|direct call|slice arguments'):
                    proof.trace(self.changed(where), p, a, w)

    def test_corrupt_fixed_byte_and_masked_destinations(self):
        for _, _, start in proof.EDGES:
            obj = self.obj['writer']
            for off in (0, 230):
                with self.assertRaisesRegex(ValueError, 'fixed byte'):
                    proof.check_writer(self.changed(start+off), start, obj)
            for field in obj['fields']:
                img = self.changed(start+field['offset'])
                with self.assertRaisesRegex(ValueError, 'callee|cleanup'):
                    proof.check_writer(img, start, obj)


if __name__ == '__main__':
    unittest.main()
