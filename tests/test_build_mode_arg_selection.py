import hashlib
import json
import struct
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from evidence_exports import comparable_export
import build_mode_arg_selection as bm
from build_mode_arg_selection import PACKET, SHA, SIZE, TARGET, analyze, generate

# Body pins retained by PR #2999 (lu LazyLock value packet) and the
# H11 packet (branch h11/lazylock-consumers); this packet re-derives
# the overlapping bodies and must not contradict them.
PR2999_ACCESSOR_SHA = '4dd07ff0fab8b3133d896254e0fecef4f983867a' \
                      '311629f10ccedb52d03ac6bc'
PR2999_INIT_SHA = 'c87c9590e5ab4cebd4a7110f74eda4a33237fac3843' \
                  '105dab89bc132924ac41c'
PR2999_TRANSFORM_SHA = '85a51029abee0fc7b2eeb3656db65feb440ea5a193' \
                       'c9687c990316cc75f78e5f'


def va_offset(data, va):
    for s in bm.sections(data):
        if (s['type'] != 8 and s['address'] <= va
                < s['address'] + s['size']):
            return s['offset'] + (va - s['address'])
    raise AssertionError(f'va {va:#x} not file-backed')


class BuildModeArgSelectionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not TARGET.exists() or TARGET.stat().st_size != SIZE:
            raise unittest.SkipTest('pinned node115 target is not '
                                    'materialised')
        cls.data = TARGET.read_bytes()
        if hashlib.sha256(cls.data).hexdigest() != SHA:
            raise unittest.SkipTest('target digest is not the '
                                    'pinned node115 distribution')
        cls.retained = json.loads(
            (PACKET / 'records.json').read_text())
        cls.payload = analyze(cls.data)
        cls.regen_dir = Path(tempfile.mkdtemp())
        generate(TARGET, cls.regen_dir)

    def test_records_match_artifact(self):
        self.assertEqual(self.payload, self.retained)

    def test_regeneration_byte_identical(self):
        for path in sorted(PACKET.iterdir()):
            if path.name == 'README.md':
                continue
            self.assertEqual(
                comparable_export(self.regen_dir / path.name),
                comparable_export(path), path.name)

    def test_no_contradiction_with_prior_packets(self):
        bodies = self.payload['bodies']
        self.assertEqual(bodies['initializer']['sha256'],
                         PR2999_INIT_SHA)
        self.assertEqual(bodies['accessor']['sha256'],
                         PR2999_ACCESSOR_SHA)
        self.assertEqual(bodies['transform']['sha256'],
                         PR2999_TRANSFORM_SHA)
        locs = self.payload['locations']
        self.assertEqual(locs['build_mode_line28']['line'], 28)
        self.assertEqual(locs['build_mode_line28']['column'], 13)
        self.assertEqual(locs['build_mode_line30']['line'], 30)
        self.assertEqual(locs['build_mode_line30']['column'], 26)

    def test_iteration_is_std_env_args(self):
        slots = self.payload['slots']
        self.assertEqual(slots['args_ctor']['target'], '0x5c9a530')
        self.assertEqual(slots['args_next']['target'], '0x5caa830')
        loc = self.payload['locations']['env_args_unwrap']
        self.assertTrue(loc['file'].endswith(
            '/library/std/src/env.rs'))
        self.assertEqual((loc['line'], loc['column']), (864, 51))
        self.assertEqual(self.payload['messages']['args_unwrap']
                         ['text'],
                         'called `Result::unwrap()` on an `Err` value')

    def test_packed_formats(self):
        packed = self.payload['packed_formats']
        self.assertEqual(packed['init_merge']['decoded'], '{0} {1}')
        self.assertEqual(packed['enum_join']['decoded'], '{0}/{1}')
        self.assertEqual(packed['enum_aws_build']['decoded'],
                         '{0}/aws_build/{1}')

    def test_literal_census(self):
        census = self.payload['literal_ref_census']
        # "/cham/" itself is never loaded by a RIP-relative reference;
        # the contains path references its tail ("cham/", length 5)
        # exactly once, from the initializer.
        self.assertEqual(census['0x4676f2']['count'], 0)
        self.assertEqual(census['0x4676f3']['count'], 1)
        self.assertEqual(census['0x4676f3']['disp_field_vas'],
                         ['0x1568fc8'])
        # Each candidate literal is loaded exactly once, and never
        # by the initializer: debug/release in the neighbouring enum
        # body, run-client as a key in its own body.
        self.assertEqual(census['0x46771d']['disp_field_vas'],
                         ['0x15648f5'])
        self.assertEqual(census['0x467722']['disp_field_vas'],
                         ['0x15648d3'])
        self.assertEqual(census['0x467729']['disp_field_vas'],
                         ['0x155f93a'])

    def test_simulation_vectors(self):
        for vec in self.payload['simulation_vectors']:
            self.assertEqual(
                bm.build_mode_value(list(vec['argv'])), vec['value'],
                vec['argv'])
        values = {tuple(v['argv']): v['value']
                  for v in self.payload['simulation_vectors']}
        self.assertEqual(values[('/opt/hl/cham/run-client',)], 'run')
        self.assertEqual(values[('/opt/hl/cham/release',)], 'release')
        self.assertEqual(values[('/a/cham/RELEASE',)], 'RELEASE')
        self.assertEqual(values[('run-client',)], 'run-client')
        self.assertEqual(values[('A', '', 'B')], 'A  B')
        self.assertEqual(bm.build_mode_value(['\u3000A\xa0', '\x1c']), 'A \x1c')

    def test_mutation_whitespace_table(self):
        self._mutated_analyze(0x479266 + 0xa0, 0x01)

    def _mutated_analyze(self, va, xor):
        data = bytearray(self.data)
        off = va_offset(bytes(data), va)
        data[off] ^= xor
        data = bytes(data)
        # Point the digest gate at the mutated copy so the failure
        # must come from the pin / literal / decode layer itself.
        saved = bm.SHA
        bm.SHA = hashlib.sha256(data).hexdigest()
        try:
            with self.assertRaises(ValueError):
                analyze(data)
        finally:
            bm.SHA = saved

    def test_mutation_packed_format_space(self):
        # The literal chunk byte of "{0} {1}" at 0x444a46: flipping
        # the space changes the decoded merge format.
        self._mutated_analyze(0x444a46, 0x01)

    def test_mutation_flag_prefix_immediate(self):
        # One byte of the "--" immediate in the prefix dispatch at
        # 0x1568f40 breaks the byte pin.
        self._mutated_analyze(0x1568f41, 0x03)

    def test_mutation_candidate_literal(self):
        # One byte of the "run-client" literal breaks the literal
        # decode.
        self._mutated_analyze(0x467729, 0x01)



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Blob(bytes):
            pass
        class Secs(list):
            pass
        class Sec(dict):
            pass
        class Arg(str):
            pass
        secs = [{'type': 1, 'address': 0x1000, 'size': 10, 'offset': 0}]
        self.assertEqual(bm.va_bytes(b'0123456789', secs, 0x1002, 3), b'234')
        self.assertEqual(bm.extent_of([(0, 16)], 5), (0, 16))
        self.assertEqual(bm.build_mode_value(['prog', 'debug']), 'prog debug')
        for fn, args in ((bm.va_bytes, (Blob(b'0123456789'), secs, 0x1002, 3)),
                         (bm.va_bytes, (bytearray(b'0123456789'), secs, 0x1002, 3)),
                         (bm.va_bytes, (b'0123456789', Secs(secs), 0x1002, 3)),
                         (bm.va_bytes, (b'0123456789', [Sec(secs[0])], 0x1002, 3)),
                         (bm.va_bytes, (b'0123456789', secs, True, 3)),
                         (bm.va_bytes, (b'0123456789', secs, 0x1002, True)),
                         (bm.extent_of, ([[0, 16]], 5)),
                         (bm.extent_of, ([(True, 16)], 5)),
                         (bm.extent_of, ([(0, 16)], True)),
                         (bm.build_mode_value, (['prog', Arg('debug')],)),
                         (bm.build_mode_value, ('prog',))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

    def test_relocation_addends_exact_operands(self):
        class Secs(list):
            pass
        class Sec(dict):
            pass
        class Name(str):
            pass
        blob = struct.pack('<QQq', 0x1000, 8, 0x2000)
        secs = [{'name': '.rela.dyn', 'offset': 0, 'size': 24}]
        self.assertEqual(bm.relocation_addends(blob, secs),
                         {0x1000: (8, 0x2000)})
        self.assertEqual(bm.relocation_addends(blob, tuple(secs)),
                         {0x1000: (8, 0x2000)})
        bad_secs = [
            Secs(secs),
            [Sec(secs[0])],
            [{'name': Name('.rela.dyn'), 'offset': 0, 'size': 24}],
            [{'name': '.rela.dyn', 'offset': True, 'size': 24}],
            [{'name': '.rela.dyn', 'offset': 0, 'size': True}],
            [{'name': '.rela.dyn', 'offset': 0.0, 'size': 24}],
            [{'name': '.rela.dyn', 'offset': 0, 'size': '24'}],
            [{'name': '.rela.dyn', 'offset': -24, 'size': 24}],
            [{'name': '.rela.dyn', 'offset': 0, 'size': -24}],
            [{'name': '.rela.dyn', 'offset': 1, 'size': 24}],
            [{'name': '.rela.dyn', 'offset': 0, 'size': 25}],
            [{'name': '.rela.dyn', 'offset': 24, 'size': 24}],
        ]
        for bad in bad_secs:
            with self.assertRaisesRegex(ValueError, 'exact'):
                bm.relocation_addends(blob, bad)
        for bad_data in (bytearray(blob), memoryview(blob)):
            with self.assertRaisesRegex(ValueError, 'exact'):
                bm.relocation_addends(bad_data, secs)


class PackedFormatTruncationControls(unittest.TestCase):
    def test_truncated_or_unterminated_refused(self):
        secs = [{'type': 1, 'address': 0x1000, 'size': 512,
                 'offset': 0}]
        valid = bytes([2]) + b'ab' + bytes([0xc0, 0]) + bytes(507)
        self.assertEqual(len(valid), 512)
        self.assertEqual(
            bm.decode_packed_format(valid, secs, 0x1000), 'ab{0}')
        long_valid = (bytes([0x80, 3, 0]) + b'xyz'
                      + bytes([0xc0, 0]) + bytes(504))
        self.assertEqual(len(long_valid), 512)
        self.assertEqual(
            bm.decode_packed_format(long_valid, secs, 0x1000),
            'xyz{0}')
        truncated = [
            bytes([1, 65]) * 256,  # no terminator in the window
            bytes([1, 65]) * 255 + bytes([0x7f, 66]),
            bytes([1, 65]) * 254 + bytes([0x80, 0xff, 0xff, 66]),
            bytes([1, 65]) * 255 + bytes([0x80, 5]),
        ]
        for data in truncated:
            self.assertEqual(len(data), 512)
            with self.assertRaisesRegex(
                    ValueError, 'packed[ -]format|packed format'):
                bm.decode_packed_format(data, secs, 0x1000)


if __name__ == '__main__':
    unittest.main()
