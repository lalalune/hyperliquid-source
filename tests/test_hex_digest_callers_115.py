"""Node #115 0x-prefixed hex encoder call census. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import hex_digest_callers_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-hex-digest-callers-115/evidence.json'


class HexDigestCallersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_census(self):
        census = self.result['census']
        self.assertEqual((census['slot_calls'], census['fixed_shape_sites'], census['other_sites']), (629, 609, 20))
        self.assertEqual(census['slot_loads'], 39)
        shapes = {k: v['sites'] for k, v in self.result['fixed_shapes'].items()}
        self.assertEqual(shapes, {'20_bytes': 440, '32_bytes': 123, '16_bytes': 46})
        self.assertFalse(self.result['gates_changed'])

    def test_committed_packet_matches(self):
        self.assertEqual(packet.render(self.result), PACKET.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(packet.main(['--out', tmp, '--check']), 0)

    def _patch(self, va, new):
        sec = next(s for s in sections(self.data)
                   if s['type'] != 8 and s['address'] <= va < s['address'] + s['size'])
        off = sec['offset'] + va - sec['address']
        broken = bytearray(self.data)
        broken[off:off + len(new)] = new
        return bytes(broken)

    def _rejects(self, data):
        with self.assertRaises(ValueError):
            packet.bind(data, self.fdes)

    def test_prefix_rejected(self):
        # "0x" -> "0X"
        self._rejects(self._patch(0x2eabb62 + 4, b'X'))

    def test_trim_test_rejected(self):
        # test r8b, r11b -> test r8b, r10b
        self._rejects(self._patch(0x2eabb84 + 2, b'\xd0'))

    def test_hex_table_rejected(self):
        # lowercase table -> 'A' at index 10
        self._rejects(self._patch(packet.TABLE + 10, b'A'))

    def test_capacity_check_rejected(self):
        # lea rax, [rcx*2+1] -> [rcx*2+2]
        self._rejects(self._patch(0x2eabb51 + 4, b'\x02'))

    def test_leaf_length_rejected(self):
        # leaf site mov ecx, 0x20 -> 0x21
        self._rejects(self._patch(0x41c51fb + 1, b'\x21'))

    def test_shape_capacity_rejected(self):
        # first 20-byte site: mov esi, 0x2a -> 0x2b (capacity no longer 2*len+2)
        self._rejects(self._patch(0x21f392d + 1, b'\x2b'))

    def test_leaf_trim_rejected(self):
        # leaf site xor r8d, r8d -> xor r9d, r9d: site leaves the fixed 32-byte shape
        self._rejects(self._patch(0x41c5200 + 2, b'\xc9'))

    def test_missing_slot_call_rejected(self):
        # nop out the slot call at the first 20-byte site: the census
        # bind reports drops to 628 calls / 439 in that shape, which
        # must be refused instead of silently rewriting the packet
        self._rejects(self._patch(0x21f393d, b'\x90\x90'))

    def test_pinned_table_is_read_only(self):
        with self.assertRaises(TypeError):
            packet.FIXED[0x2eabb51] = '00'

    def test_direct_call_rejected(self):
        # turn the slot call at the first 20-byte site into call rel32 to the encoder
        site = 0x21f393d
        rel = (packet.ENCODER - (site + 5)).to_bytes(4, 'little', signed=True)
        self._rejects(self._patch(site, b'\xe8' + rel + b'\x90'))


class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        class ResultDict(dict): pass
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))

    def test_exact_site_and_function_addresses(self):
        # classify/function_of/string_ties take qword addresses:
        # bool/float/str spellings, negative or past-qword values and
        # sites outside the 24-byte window were silently filed as
        # unclassified, aliased a real function, or crashed raw.
        window = (b'\xbe\x2a\x00\x00\x00\xb9\x14\x00\x00\x00'
                  + b'\x90' * 11 + b'\x45\x31\xc0')
        data = window + b'\xff\x15' + b'\x00' * 4
        # text() is stubbed by the harness only; here classify is
        # exercised through bind's census, so pin the helpers that
        # need no image: function_of over a synthetic FDE table.
        fn = packet.function_of([{'start': 0x1000, 'end': 0x2000}])
        self.assertEqual(fn(0x1000), 0x1000)
        self.assertEqual(fn(0x1fff), 0x1000)
        for bad in (True, 4096.0, '0x1000', -1, 1 << 64):
            with self.assertRaises(ValueError):
                fn(bad)
        for bad_fdes in ({'start': 0x1000, 'end': 0x2000},
                         [{'start': True, 'end': 0x2000}],
                         [{'start': 0x1000, 'end': 8192.0}],
                         [{'start': -1, 'end': 0x2000}]):
            with self.assertRaises(ValueError):
                packet.function_of(bad_fdes)
        with self.assertRaises(ValueError):
            packet.classify(bytearray(data), [])
        with self.assertRaises(ValueError):
            packet.classify(data, {0x1000: None})
        with self.assertRaises(ValueError):
            packet.string_ties(data, [{'start': 0x1000, 'end': 0x2000}],
                               {4096.0})
        with self.assertRaises(ValueError):
            packet.string_ties(data, [{'start': 0x1000, 'end': 0x2000}],
                               {0x3000})


    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to function_of() through
        # dict lookup. Exact stored keys behave the same.

        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': 0x1000, 'end': 0x2000}]
        self.assertEqual(packet.function_of(good)(0x1008), 0x1000)
        for field in ('start', 'end'):
            with self.assertRaises(ValueError):
                packet.function_of([respell(good[0], field)])


class HexDigestCallersRenderExactTest(unittest.TestCase):
    def test_render_requires_exact_nested_evidence(self):
        # Only the top-level dict was exact-checked: fabricated
        # nested values rendered as if they were bind evidence.
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
        for bad in ({'a': 1.5}, {'a': (1,)}, {1: 'a'},
                    {'a': b'x'}, {'a': float('nan')}):
            with self.assertRaises(ValueError):
                packet.render(bad)
        cyclic = {}
        cyclic['self'] = cyclic
        with self.assertRaises(ValueError):
            packet.render(cyclic)
        loop = []
        loop.append(loop)
        with self.assertRaises(ValueError):
            packet.render({'a': loop})



class OutputAliasTests(unittest.TestCase):
    def test_report_name_aliased_to_binary_refuses(self):
        # A report name hardlinked/symlinked to the pinned
        # binary (or the binary filed under a report name)
        # would be truncated by the report write. Refusal
        # lands before mkdir or any output write, and the
        # binary bytes stay untouched.
        import importlib.util
        import os
        import sys
        import tempfile
        from pathlib import Path
        root_dir = Path(__file__).resolve().parents[1]
        sys.path[:0] = [str(root_dir), str(root_dir / 'tools')]
        spec = importlib.util.spec_from_file_location(
            'hex_digest_callers_115_alias_subject',
            root_dir / 'tools' / 'hex_digest_callers_115.py')
        subject = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(subject)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'hl-node'
            binary.write_bytes(b'pinned-binary')
            for kind in ('hardlink', 'symlink'):
                output = root / ('out-' + kind)
                output.mkdir()
                if kind == 'hardlink':
                    os.link(binary, output / 'evidence.json')
                else:
                    os.symlink(binary, output / 'evidence.json')
                with self.assertRaisesRegex(
                        ValueError, 'overwrite the pinned binary'):
                    subject.generate(binary, output)
                self.assertEqual(binary.read_bytes(),
                                 b'pinned-binary')
            plain = root / 'plain'
            subject._refuse_output_alias(
                binary, plain, ('evidence.json',))
            self.assertFalse(plain.exists())


if __name__ == '__main__':
    unittest.main()
