import copy
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import node115_cli_common_settings as common


class CommonSettingsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
        cls.spec = json.loads((common.PACKET / 'spec.json').read_text())
        cls.image = common.Image(cls.data)
        cls.records = common.collect(cls.data, cls.spec)

    def changed(self, va):
        data = bytearray(self.data)
        data[self.image.offset(va, 1)] ^= 1
        return bytes(data)

    def test_complete_producer_names_and_flags(self):
        expected = ['write-trades', 'write-fills', 'write-raw-book-diffs',
                    'write-order-statuses', 'write-misc-events',
                    'write-hip3-oracle-updates', 'write-user-clearinghouse-states',
                    'write-system-and-core-writer-actions',
                    'disable-output-file-buffering', 'batch-by-block',
                    'stream-with-block-info', 'serve-evm-rpc', 'serve-info',
                    'replica-cmds-style']
        self.assertEqual([r['longName'] for r in self.records['options']], expected)
        self.assertEqual([r['initialFlags'] for r in self.records['options']],
                         ['0x424' if i in (6, 13) else '0x404' for i in range(14)])
        self.assertEqual(sum(r['bytes'] for r in self.records['functions']), 11696)
        self.assertEqual(self.records['masks'], [])

    def test_real_alias_internal_name_and_predicate_bytes(self):
        self.assertEqual(self.records['alias']['name'], 'serve-eth-rpc')
        self.assertEqual(self.records['alias']['entryByte'], 0)
        self.assertEqual(self.records['style']['internalName'], 'actions')
        self.assertEqual(self.records['style']['acceptedComparisons'],
                         ['actions', 'recent-actions', 'actions-and-responses'])
        self.assertEqual(self.records['style']['errorText'], 'Matching variant not found')

    def test_identity_rejects_a_real_mutation(self):
        with self.assertRaisesRegex(ValueError, 'size/SHA256'):
            common.collect(self.changed(0x92ab5a), self.spec)

    def test_mutated_name_pool_is_not_accepted_after_hash_control_is_removed(self):
        # Internal derivation deliberately bypasses only the outer digest gate:
        # this is an actual input-byte corruption control, not a fabricated record.
        with self.assertRaisesRegex(ValueError, 'exact long option name'):
            common.derive(common.Image(self.changed(0x92ab5a)), self.spec)

    def test_mutated_flag_store_is_not_accepted(self):
        with self.assertRaisesRegex(ValueError, 'anchor: flagWriter'):
            common.derive(common.Image(self.changed(0x5656e9b + 7)), self.spec)

    def test_mutated_registration_displacement_is_not_accepted(self):
        with self.assertRaisesRegex(ValueError, 'anchor: registration'):
            common.derive(common.Image(self.changed(0x5656ec5 + 2)), self.spec)

    def test_mutated_alias_visibility_entry_is_not_accepted(self):
        with self.assertRaisesRegex(ValueError, 'anchor: alias-empty-entry'):
            common.derive(common.Image(self.changed(0x5658d79 + 3)), self.spec)

    def test_mutated_style_comparison_changes_the_real_operand_contract(self):
        mutant = common.Image(self.changed(0x565985e))
        self.assertNotEqual(common.style_names(mutant)[0], 'actions')
        with self.assertRaisesRegex(ValueError, 'anchor: style'):
            common.derive(mutant, self.spec)

    def test_mutated_callback_relocation_is_not_accepted(self):
        data = bytearray(self.data)
        section = next(s for s in self.image.sections if s['name'] == '.rela.dyn')
        for pos in range(section['offset'], section['offset'] + section['size'], 24):
            if struct.unpack_from('<Q', data, pos)[0] == 0x64aa928:
                data[pos + 16] ^= 1
                break
        else:
            self.fail('actual callback relocation absent')
        with self.assertRaisesRegex(ValueError, 'RELATIVE writer'):
            common.derive(common.Image(bytes(data)), self.spec)

    def test_mutated_fde_range_is_not_a_full_function(self):
        fde = self.records['functions'][0]['fde']
        with self.assertRaisesRegex(ValueError, 'FDE extent'):
            common.derive(common.Image(self.changed(fde['fde'] + 12)), self.spec)

    def test_mutated_actual_lsda_encoding_is_not_accepted(self):
        table = self.records['functions'][0]['exceptionTable']
        with self.assertRaisesRegex(ValueError, 'LSDA call-site encoding'):
            common.derive(common.Image(self.changed(int(table['callSiteEncodingVA'], 16))),
                          self.spec)


    def packet_verifier(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('common_settings_packet_verifier',
                                                     common.PACKET / 'verify.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_actual_native_byte_corruption_is_rejected(self):
        import re
        verifier = self.packet_verifier()
        text = (common.PACKET / 'common-constructor.gnu.objdump').read_text(encoding='utf-8-sig')
        rows = json.loads((common.PACKET / 'independent-instructions.json').read_text())[
            'common-output-option-constructor']
        self.assertEqual(verifier.compare_native(text, rows), 1486)
        mutant = re.sub(r'(?m)^(\s*5656bf0:\s+)55', r'\g<1>54', text, count=1)
        self.assertNotEqual(mutant, text)
        with self.assertRaisesRegex(ValueError, 'native address/bytes'):
            verifier.compare_native(mutant, rows)

    def test_missing_native_instruction_row_is_rejected(self):
        import re
        verifier = self.packet_verifier()
        text = (common.PACKET / 'common-constructor.gnu.objdump').read_text(encoding='utf-8-sig')
        rows = json.loads((common.PACKET / 'independent-instructions.json').read_text())[
            'common-output-option-constructor']
        mutant = re.sub(r'(?m)^\s*5656bf0:.*\n', '', text, count=1)
        self.assertNotEqual(mutant, text)
        with self.assertRaisesRegex(ValueError, 'native instruction count'):
            verifier.compare_native(mutant, rows)



class RequireExactTests(unittest.TestCase):
    def test_require_exact_bool_and_str(self):
        import node115_cli_common_settings as mod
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
        img = object.__new__(common.Image)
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
        img = common.Image.__new__(common.Image)
        img.data = b"\xff\x15" + struct.pack("<i", 0x10) + bytes(0x100)
        img.sections = [{"name": ".text", "type": 1, "address": 0x1000,
                         "offset": 0, "size": 0x100}]
        img.cies = {}
        img.fdes = [{"start": 0x1000, "end": 0x1010}]
        img.relocations = {0x2000: [{"slot": "0x2000", "type": 8,
                                     "symbol": 0, "addend": "0x3000"}]}
        return img
    def test_deleted_image_fields_refused(self):
        self.assertEqual(self._image().offset(0x1000, 4), 0)
        self.assertEqual(self._image().read(0x1002, 2), b"\x10\x00")
        self.assertEqual(self._image().fde(0x1000, 0x1010)["end"], 0x1010)
        self.assertEqual(self._image().relative(0x1000, b"\xff\x15"), 0x1016)
        self.assertEqual(self._image().writer(0x2000, 0x3000)["type"], 8)
        for field, call in (("sections", lambda i: i.offset(0x1000, 4)),
                            ("data", lambda i: i.read(0x1000, 4)),
                            ("sections", lambda i: i.read(0x1000, 4)),
                            ("fdes", lambda i: i.fde(0x1000, 0x1010)),
                            ("data", lambda i: i.relative(0x1000, b"\xff\x15")),
                            ("sections", lambda i: i.relative(0x1000, b"\xff\x15")),
                            ("relocations", lambda i: i.writer(0x2000, 0x3000))):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)


class RequireSurrogate2145Test(unittest.TestCase):
    def test_require_refuses_surrogate_message_2145(self):
        # An exact str holding a lone surrogate passed the type
        # gate, so the refusal carried text that cannot be
        # written as UTF-8 instead of refusing the message.
        for ok in (True, False):
            with self.assertRaises(ValueError):
                common.require(ok, '\ud800')
        common.require(True, 'checked fact')

if __name__ == '__main__':
    unittest.main()
