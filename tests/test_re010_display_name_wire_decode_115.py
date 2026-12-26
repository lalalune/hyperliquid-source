import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import re010_display_name_wire_decode_115 as profile


class DisplayNameWireDecodeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = profile.BINARY.read_bytes()

    def test_selected_wire_name_maps_to_payload_and_tag(self):
        summary, edges, functions, windows, _, _ = profile.extract(self.data)
        self.assertEqual(summary['wire_name'], 'setDisplayName')
        self.assertEqual(summary['variant_index'], 19)
        self.assertEqual(summary['matcher_length_arm'], '0x2ba0d30')
        self.assertEqual(summary['action_arm'], '0x2b8367b')
        self.assertEqual(summary['action_type'], 'SetDisplayNameAction')
        self.assertEqual(summary['field_name'], 'displayName')
        self.assertEqual(summary['payload_helper'], '0x20647f0')
        self.assertEqual(summary['internal_tag'], '0x99')
        self.assertEqual(summary['action_output_size'], 0xf0)
        self.assertEqual(summary['action_output_pointer_register'], 'rdx')
        self.assertEqual(len(edges), 7)
        self.assertEqual(len(functions), 3)
        self.assertGreaterEqual(len(windows), 10)

    def test_output_is_deterministic_and_manifested(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            profile.generate(profile.BINARY, root / 'a')
            profile.generate(profile.BINARY, root / 'b')
            a, b = root / 'a', root / 'b'
            names = sorted(p.name for p in a.iterdir())
            self.assertEqual(names, sorted(p.name for p in b.iterdir()))
            for name in names:
                self.assertEqual((a / name).read_bytes(), (b / name).read_bytes())
            self.assertEqual({line.split('  ', 1)[1] for line in (a / 'MANIFEST.sha256').read_text().splitlines() if line.strip()}, {p.name for p in a.iterdir() if p.is_file()} - {'MANIFEST.sha256'})
            for line in (a / 'MANIFEST.sha256').read_text().splitlines():
                digest, name = line.split('  ', 1)
                self.assertEqual(hashlib.sha256((a / name).read_bytes()).hexdigest(), digest)

    def test_wrong_artifact_digest_is_rejected(self):
        mutated = bytearray(self.data)
        mutated[-1] ^= 1
        with self.assertRaisesRegex(ValueError, 'Unexpected node #115 digest'):
            profile.extract(bytes(mutated))

    def test_index_nineteen_table_mutation_is_rejected(self):
        secs = profile.sections(self.data)
        mutated = bytearray(self.data)
        off = profile.va_to_offset(mutated, secs, 0x607074, 4)
        mutated[off] ^= 1
        with patch.object(profile, 'DIGEST', hashlib.sha256(mutated).hexdigest()):
            with self.assertRaisesRegex(ValueError, 'Unexpected index-19 target'):
                profile.extract(bytes(mutated))

    def test_set_display_name_compare_mutation_is_rejected(self):
        secs = profile.sections(self.data)
        mutated = bytearray(self.data)
        off = profile.va_to_offset(mutated, secs, 0x2ba0d56, 1)
        mutated[off] ^= 1
        with patch.object(profile, 'DIGEST', hashlib.sha256(mutated).hexdigest()):
            with self.assertRaisesRegex(ValueError, 'SetDisplayName matcher arm mismatch'):
                profile.extract(bytes(mutated))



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
        class Real(float):
            pass
        class Buf(bytearray):
            pass
        _secs = [{'type': 1, 'address': 0, 'size': 10, 'offset': 0}]
        self.assertEqual(profile.va_to_offset(b'0123456789', _secs, 2, 3), 2)
        self.assertEqual(profile.read_va(b'0123456789', _secs, 2, 3), b'234')
        for fn, args in ((profile.va_to_offset, (Blob(b'0123456789'), [{'type': 1, 'address': 0, 'size': 10, 'offset': 0}], 2, 3)),
                         (profile.va_to_offset, (b'0123456789', Keys([{'type': 1, 'address': 0, 'size': 10, 'offset': 0}]), 2, 3)),
                         (profile.va_to_offset, (b'0123456789', [{'type': 1, 'address': 0, 'size': 10, 'offset': 0}], True, 3)),
                         (profile.va_to_offset, (b'0123456789', [{'type': 1, 'address': 0, 'size': 10, 'offset': 0}], 2, Va(3))),
                         (profile.read_va, (Blob(b'0123456789'), [{'type': 1, 'address': 0, 'size': 10, 'offset': 0}], 2, 3)),
                         (profile.read_va, (b'0123456789', [{'type': 1, 'address': 0, 'size': 10, 'offset': 0}], Va(2), 3)),
                         (profile.read_va, (b'0123456789', [{'type': 1, 'address': 0, 'size': 10, 'offset': 0}], 2, True)),
                         (profile.write_tsv, (None, Keys(['a']), [('1',)])),
                         (profile.write_tsv, (None, ['a'], Keys([('1',)])))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


class Surrogate0245Test(unittest.TestCase):
    def test_refuses_malformed_input_0245(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        import re010_display_name_wire_decode_115 as _mod0245
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            _mod0245.extract('\ud800')
        with self.assertRaisesRegex(ValueError, "digest"):
            _mod0245.extract(b'not the pinned artifact')
if __name__ == '__main__':
    unittest.main()
