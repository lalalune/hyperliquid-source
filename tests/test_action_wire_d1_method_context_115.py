import json
import unittest
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import action_wire_d1_method_context_115 as subject
from elf_index import sections


class D1MethodContextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = subject.TARGET.read_bytes()

    def test_records_reproduce(self):
        expected = json.loads((ROOT / 'research/work-items/RE-005-node115-d1-method-context/records.json')
                              .read_text(encoding='utf-8'))
        self.assertEqual(subject.extract(self.original), expected)

    def test_wrong_target_identity_rejects_before_analysis(self):
        changed = bytearray(self.original)
        changed[-1] ^= 1
        with self.assertRaisesRegex(ValueError, 'target size/SHA-256 mismatch'):
            subject.extract(bytes(changed))

    def test_relocation_target_corruption_rejects(self):
        changed = bytearray(self.original)
        rela = next(s for s in sections(changed) if s['name'] == '.rela.dyn')
        for pos in range(rela['offset'], rela['offset'] + rela['size'], 24):
            slot = struct.unpack_from('<Q', changed, pos)[0]
            if slot == 0x64e8e48:
                struct.pack_into('<q', changed, pos + 16, 0x442d008)
                break
        else:
            self.fail('fixture lacks the expected relocation slot')
        with self.assertRaisesRegex(ValueError, 'relocation target mismatch'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_nested_callback_instruction_corruption_rejects(self):
        changed = bytearray(self.original)
        offset = 0x442d192 - 0x1000
        self.assertEqual(changed[offset:offset + 2], b'\xff\x10')
        changed[offset + 1] = 0x11
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x442d179'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_direct_handoff_corruption_rejects(self):
        changed = bytearray(self.original)
        offset = 0x442d31f - 0x1000
        self.assertEqual(changed[offset:offset + 5].hex(), 'e80c9a2b00')
        changed[offset + 1] ^= 1
        with self.assertRaisesRegex(ValueError, 'instruction witness mismatch at 0x442d30a'):
            subject.extract(bytes(changed), expected_digest=None)

    def test_fde_boundary_corruption_rejects(self):
        changed = bytearray(self.original)
        # FDEs are parsed from .eh_frame; corrupt the FDE's initial-location encoding.
        frame = next(s for s in sections(changed) if s['name'] == '.eh_frame')
        changed[frame['offset'] + 8] ^= 1
        with self.assertRaises(ValueError):
            subject.extract(bytes(changed), expected_digest=None)



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        sec = {'name': '.text', 'address': 0x1000, 'size': 16, 'offset': 4}
        data = bytes(range(32))
        self.assertIsNone(subject.require(True, 'ok'))
        self.assertEqual(subject.file_offset(data, sec, 0x1002, 3), 6)
        rela = [{'name': '.rela.dyn', 'type': 4, 'offset': 0, 'size': 24}]
        raw = struct.pack('<QQq', 0x1000, 8, 0x2000)
        self.assertEqual(subject.relocation_targets(raw, rela, {0x1000: 0x2000}),
                         [{'slot': '0x1000', 'relocation_type': 'R_X86_64_RELATIVE', 'addend': '0x2000'}])
        for fn, args, kw in ((subject.require, (1, 'ok'), {}),
                         (subject.require, (True, Text('ok')), {}),
                         (subject.file_offset, (Blob(data), sec, 0x1002, 3), {}),
                         (subject.file_offset, (bytearray(data), sec, 0x1002, 3), {}),
                         (subject.file_offset, (data, Map(sec), 0x1002, 3), {}),
                         (subject.file_offset, (data, sec, Va(0x1002), 3), {}),
                         (subject.file_offset, (data, sec, 0x1002, True), {}),
                         (subject.relocation_targets, (Blob(raw), rela, {0x1000: 0x2000}), {}),
                         (subject.relocation_targets, (raw, Keys(rela), {0x1000: 0x2000}), {}),
                         (subject.relocation_targets, (raw, rela, Map({0x1000: 0x2000})), {}),
                         (subject.extract, (Blob(b'x'),), {}),
                         (subject.extract, (b'x',), {'expected_digest': Text('a' * 64)})):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args, **kw)

if __name__ == '__main__':
    unittest.main()
