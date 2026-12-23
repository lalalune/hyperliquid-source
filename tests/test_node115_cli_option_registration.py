"""Corruption controls for the actual captured Node115 registration contract."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from node115_cli_option_registration import Image, derive, TARGET_SHA256
SPEC = ROOT / 'research/work-items/RE-012-node115-cli-option-registration/spec.json'
TARGET = ROOT / 'artifacts/node/115/hl-node'

class RegistrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = TARGET.read_bytes()
        if hashlib.sha256(cls.data).hexdigest() != TARGET_SHA256:
            raise RuntimeError('Materialize the pinned Node115 input; no skip or substitute')
        cls.spec = json.loads(SPEC.read_text())
        cls.image = Image(cls.data)

    def changed(self, va, xor=1):
        data = bytearray(self.data)
        data[self.image.offset(va, 1)] ^= xor
        return Image(data, verify_identity=False)

    def operand(self, name):
        row = next(r for r in self.spec['facts'] if r['name'] == name)
        return int(row['site'], 16) + len(bytes.fromhex(row['prefix']))

    def check_fact(self, name):
        with self.assertRaisesRegex(ValueError, 'fact operand: ' + name):
            derive(self.changed(self.operand(name)), self.spec)

    def test_real_target_contract(self):
        out = derive(self.image, self.spec)
        self.assertEqual((len(out['functions']), len(out['facts']), len(out['calls'])), (12, 21, 23))
        self.assertEqual(out['versionLiteral'], 'version')
        self.assertEqual(sum(f['bytes'] for f in out['functions']), 6165)
        self.assertFalse(out['capturedExecution'])
        self.assertFalse(out['componentGate'])

    def test_public_identity_refuses_changed_capture(self):
        data = bytearray(self.data)
        data[-1] ^= 1
        with self.assertRaisesRegex(ValueError, 'sole Node115 identity'):
            Image(data)

    def test_refuses_other_declared_target(self):
        spec = copy.deepcopy(self.spec)
        spec['targetSHA256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'spec target'):
            derive(self.image, spec)

    def test_actual_global_operand(self):
        self.check_fact('global')

    def test_actual_required_operand(self):
        self.check_fact('required')

    def test_actual_last_operand(self):
        self.check_fact('last')

    def test_actual_takes_value_operand(self):
        self.check_fact('takes-value')

    def test_actual_help_literal(self):
        self.check_fact('help-literal')

    def test_actual_overlapping_version_operand(self):
        self.check_fact('version-overlap')

    def test_actual_special_name_masks(self):
        for name in ['help-clear', 'version-clear', 'app-settings-field']:
            with self.subTest(name=name):
                self.check_fact(name)

    def test_actual_record_copy_and_stride_operands(self):
        for name in ['arg-copy-bytes', 'flag-record-stride', 'option-record-stride',
                     'flag-record-prefix-copy', 'option-record-copy']:
            with self.subTest(name=name):
                self.check_fact(name)

    def test_actual_short_none_sentinel(self):
        self.check_fact('short-none-tag')

    def test_actual_call_displacement(self):
        row = next(r for r in self.spec['calls'] if r['form'] == 'direct')
        with self.assertRaisesRegex(ValueError, 'call binding'):
            derive(self.changed(int(row['site'], 16) + 1), self.spec)

    def test_actual_relative_writer(self):
        section = next(s for s in self.image.sections if s['name'] == '.rela.dyn')
        data = bytearray(self.data)
        entries = [p for p in range(section['offset'], section['offset'] + section['size'], 24)
                   if struct.unpack_from('<Q', data, p)[0] == 0x64e1cf0]
        self.assertEqual(len(entries), 1)
        data[entries[0] + 16] ^= 1
        with self.assertRaisesRegex(ValueError, 'unique RELATIVE writer'):
            derive(Image(data, verify_identity=False), self.spec)

    def test_actual_fde_extent(self):
        fde = next(f for f in self.image.fdes if f['start'] == 0x1638840)
        data = bytearray(self.data)
        p = self.image.offset(fde['fde'], 16)
        self.assertEqual(struct.unpack_from('<I', data, p + 12)[0], 1923)
        data[p + 12] ^= 1
        with self.assertRaisesRegex(ValueError, 'function FDE range'):
            derive(Image(data, verify_identity=False), self.spec)

    def test_actual_opcode_control(self):
        site = int(self.spec['facts'][0]['site'], 16)
        with self.assertRaisesRegex(ValueError, 'fact opcode: global'):
            derive(self.changed(site), self.spec)

    def test_actual_lsda_encoding(self):
        out = derive(self.image, self.spec)
        table = out['functions'][0]['exceptionTable']
        self.assertEqual(len(table['sites']), 15)
        self.assertEqual(table['sites'][0]['landing'], '0x1638fa8')
        with self.assertRaisesRegex(ValueError, 'LSDA call-site encoding'):
            derive(self.changed(int(table['callSiteEncodingVA'], 16)), self.spec)

    def test_actual_lsda_table_size(self):
        out = derive(self.image, self.spec)
        va = int(out['functions'][0]['exceptionTable']['callSiteEncodingVA'], 16) + 1
        with self.assertRaises(ValueError):
            derive(self.changed(va), self.spec)


    @classmethod
    def packet_comparator(cls):
        import importlib.util
        path = SPEC.parent / 'verify.py'
        module_spec = importlib.util.spec_from_file_location('registration_packet_verifier', path)
        module = importlib.util.module_from_spec(module_spec)
        module_spec.loader.exec_module(module)
        return module

    def test_corrupted_original_native_byte_is_rejected(self):
        import re
        expected = json.loads((SPEC.parent / 'independent-instructions.json').read_text())['0x1638840']
        lines = (SPEC.parent / '0x1638840.gnu.objdump').read_text().splitlines()
        index = next(i for i, line in enumerate(lines) if re.match(r'^\s*1638840:', line))
        self.assertIn('55', lines[index])
        lines[index] = lines[index].replace('55', '54', 1)
        with self.assertRaisesRegex(ValueError, 'native address/bytes'):
            self.packet_comparator().compare_native('\n'.join(lines), expected)

    def test_missing_original_native_row_is_rejected(self):
        import re
        expected = json.loads((SPEC.parent / 'independent-instructions.json').read_text())['0x1638840']
        lines = (SPEC.parent / '0x1638840.gnu.objdump').read_text().splitlines()
        index = next(i for i, line in enumerate(lines) if re.match(r'^\s*1638840:', line))
        del lines[index]
        with self.assertRaisesRegex(ValueError, 'native instruction count'):
            self.packet_comparator().compare_native('\n'.join(lines), expected)


class RequireExactTests(unittest.TestCase):
    def test_require_exact_bool_and_str(self):
        import node115_cli_option_registration as mod
        for condition in (1, 0, 'false', '', None, [1]):
            with self.assertRaisesRegex(ValueError, 'exact bool'):
                mod.require(condition, 'checked fact')
        for message in (123, None, b'x'):
            with self.assertRaisesRegex(ValueError, 'exact str'):
                mod.require(True, message)
        mod.require(True, 'checked fact')
        with self.assertRaisesRegex(ValueError, 'checked fact'):
            mod.require(False, 'checked fact')

class ImageOffsetGuard(unittest.TestCase):
    def test_offset_requires_exact_int_va_and_size(self):
        img = object.__new__(Image)
        img.data = bytes(32)
        img.sections = [{"address": 0x1000, "offset": 0, "size": 16, "type": 1}]
        self.assertEqual(img.offset(0x1000, 1), 0)
        self.assertEqual(img.offset(0x100F, 1), 15)
        for va, size in ((float(0x1000), 1), (True, 1), ("4096", 1),
                         (0x1000, 1.0), (0x1000, True), (0x1000, "1")):
            with self.assertRaises(ValueError):
                img.offset(va, size)



class DeletedFieldControls(unittest.TestCase):
    def _image(self):
        img = Image.__new__(Image)
        img.data = bytes(0x100)
        img.sections = [{"name": ".text", "type": 1, "address": 0x1000,
                         "offset": 0, "size": 0x100}]
        img.cies, img.fdes = {}, []
        return img
    def _rela_image(self):
        img = self._image()
        img.data = struct.pack("<QQq", 0x2000, 8, 0x3000)
        img.sections = [{"name": ".rela.dyn", "type": 4, "address": 0x4000,
                         "offset": 0, "size": 24}]
        return img
    def test_deleted_image_fields_refused(self):
        self.assertEqual(self._image().offset(0x1000, 4), 0)
        self.assertEqual(self._image().read(0x1000, 4), bytes(4))
        self.assertEqual(self._rela_image().relative_writers(0x2000),
                         [(8, 0, 0x3000)])
        for field, call in (("sections", lambda i: i.offset(0x1000, 4)),
                            ("data", lambda i: i.read(0x1000, 4)),
                            ("sections", lambda i: i.read(0x1000, 4)),
                            ("data", lambda i: i.relative_writers(0x2000)),
                            ("sections", lambda i: i.relative_writers(0x2000))):
            img = self._rela_image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)


class RequireSurrogate2145Test(unittest.TestCase):
    def test_require_refuses_surrogate_message_2145(self):
        # An exact str holding a lone surrogate passed the type
        # gate, so the refusal carried text that cannot be
        # written as UTF-8 instead of refusing the message.
        import node115_cli_option_registration as _mod2145
        for ok in (True, False):
            with self.assertRaises(ValueError):
                _mod2145.require(ok, '\ud800')
        _mod2145.require(True, 'checked fact')

class OffsetExactTests(unittest.TestCase):
    def image(self, address=0x1000):
        img = Image.__new__(Image)
        img.sections = [{'type': 1, 'address': address, 'size': 0x100, 'offset': 0x200}]
        img.data = b'\xaa' * 0x300
        return img

    def test_offset_exact_qword_va_and_size(self):
        class Sub(int):
            pass
        img = self.image()
        self.assertEqual(img.offset(0x1010, 4), 0x210)
        self.assertEqual(img.read(0x1010, 2), b'\xaa\xaa')
        # bool va aliases address 1 in a zero-based section.
        self.assertEqual(self.image(address=0).offset(1, 1), 0x201)
        bad = [(True, 1), (0x1000, True), (4096.0, 1), (0x1000, 1.0),
               (Sub(0x1000), 1), (0x1000, Sub(1)), ('4096', 1),
               (0x1000, None), (-1, 1), (1 << 64, 1), (0x1000, -1),
               (0x1000, 1 << 64)]
        for va, size in bad:
            with self.subTest(va=va, size=size):
                target = self.image(address=0) if va is True else img
                with self.assertRaisesRegex(
                        ValueError, 'unique file-backed VA|exact int va and size'):
                    target.offset(va, size)


if __name__ == '__main__':
    unittest.main()
