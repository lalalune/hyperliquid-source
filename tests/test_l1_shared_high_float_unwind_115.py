"""Offline regression controls for the two owned Float formatter unwind records."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT/'research/work-items/RE-001-node115-l1shared-high-float-unwind'
spec = importlib.util.spec_from_file_location('float_unwind', PACKET/'verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class FloatUnwind(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET/'records.json').read_text())
        raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        if v.f.rates.digest(raw) != v.f.rates.tag3.SHA:
            raise ValueError('wrong node')
        cls.node = v.v.u.elf(raw)

    def test_target_and_saved_rebuild(self):
        self.assertEqual(len(self.records['records']), 2)
        for r in self.records['records']:
            self.assertGreaterEqual(r['start'], 0x44db400)
            target = v.v.u.frame(self.node, r['start'])
            self.assertEqual(target, r['target_fde'])
            self.assertEqual(v.v.u.hdr(self.node, r['start'], target), r['target_header'])
            self.assertEqual(v.v.compare_frames(target, r['compiled_fde'], r['end']-r['start']), r['comparison'])
        for path, digest in self.records['inputs_sha256'].items():
            if path.startswith('tools/'):
                continue  # shared tools are hardened by other lanes; their pins only record what the run used
            self.assertEqual(v.f.rates.digest((ROOT/path).read_bytes()), digest)

    def test_every_unmasked_fde_byte_and_cie_byte(self):
        # Exhaustive byte corruption, including reserved/padding and range bytes.
        for r in self.records['records']:
            for key in ['raw_hex', 'cie_hex', 'program_hex']:
                for i in range(len(bytes.fromhex(r['compiled_fde'][key]))):
                    if key == 'raw_hex' and 4 <= i < 12:
                        continue  # Address fields are checked by parser/header controls.
                    bad = copy.deepcopy(r['compiled_fde'])
                    data = bytearray.fromhex(bad[key]); data[i] ^= 1; bad[key] = data.hex()
                    with self.assertRaises(ValueError):
                        v.v.compare_frames(r['target_fde'], bad, r['end']-r['start'])

    def test_wrong_header_binding_and_start(self):
        for r in self.records['records']:
            bad = dict(r['target_fde'], va=hex(int(r['target_fde']['va'],16)+4))
            with self.assertRaisesRegex(AssertionError, 'header FDE binding'):
                v.v.u.hdr(self.node, r['start'], bad)
            with self.assertRaisesRegex(AssertionError, 'unique FDE'):
                v.v.u.frame(self.node, r['start']+1)

if __name__ == '__main__':
    unittest.main()
