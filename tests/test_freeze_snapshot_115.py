"""Node #115 freeze height, snapshot divisor and periodic path. Mutations stay in a copied image."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
import freeze_snapshot_115 as packet

PACKET = ROOT / 'research/work-items/RE-008-freeze-snapshot-115/evidence.json'


class FreezeSnapshotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check(packet.TARGET, manifest_item(ROOT, packet.RELATIVE))
        cls.data = packet.TARGET.read_bytes()
        _, cls.fdes, _ = fde_extents(cls.data)
        cls.result = packet.bind(cls.data, cls.fdes)

    def test_censuses(self):
        self.assertEqual(self.result['freeze_height']['stores'],
                         {'+0x1c58': ['0x54c9be2'], '+0x1c60': ['0x54c9bed']})
        self.assertEqual(self.result['freeze_height']['setter_direct_calls'], ['0x5399650'])
        self.assertEqual(self.result['snapshot_divisor']['store'], ['0x539e19c'])
        self.assertEqual(self.result['freeze_file']['slot_users'], ['0x5443930', '0x59ec200'])
        self.assertEqual(self.result['sha256'], packet.SHA256)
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

    def test_window_rejected(self):
        # add rcx, 50000 -> 50001
        self._rejects(self._patch(0x54c9bb7 + 3, b'\x51'))

    def test_existing_compare_rejected(self):
        # jae -> jb on the Some(old) compare
        self._rejects(self._patch(0x54c9ba0, b'\x72'))

    def test_ok_tag_rejected(self):
        # 0x1a2 -> 0x1a3
        self._rejects(self._patch(0x54c9bf4 + 3, b'\xa3'))

    def test_divisor_constant_rejected(self):
        # mov eax, 10000 -> 10001
        self._rejects(self._patch(0x5398318 + 1, b'\x11'))

    def test_divisor_error_tag_rejected(self):
        # 0x155 -> 0x156
        self._rejects(self._patch(0x539832f + 4, b'\x56'))

    def test_freeze_path_rejected(self):
        # freeze_abci_height -> freeze_abci_heighT
        self._rejects(self._patch(0x445085 + 37, b'T'))

    def test_hour_gate_rejected(self):
        # cmp al, 2 -> cmp al, 3
        self._rejects(self._patch(0x5a08930 + 1, b'\x03'))

    def test_day_shift_rejected(self):
        # mov esi, -1 -> -2
        self._rejects(self._patch(0x5a089ba + 1, b'\xfe'))

    def test_extra_store_rejected(self):
        # turn the +0x1c60 load at 0x54c9b96 into a store (8b -> 89): census must change
        self._rejects(self._patch(0x54c9b96 + 1, b'\x89'))


class ExactTypeControls(unittest.TestCase):
    def test_exact_operand_types(self):
        class ResultDict(dict): pass
        class FdesList(list): pass
        for args in ((bytearray(64), []), (bytes(64), FdesList())):
            with self.assertRaises(ValueError):
                packet.bind(*args)
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        with self.assertRaises(ValueError):
            packet.render(ResultDict(a=1))


import struct
from unittest import mock


class TruncatedInputRegressionTests(unittest.TestCase):

    SECTIONS = [
        {'name': '.text', 'type': 1, 'address': 0x100000, 'offset': 0, 'size': 0x8000},
        {'name': '.rodata', 'type': 1, 'address': 0x200000, 'offset': 0x8000, 'size': 0x4000},
        {'name': '.rela.dyn', 'type': 4, 'address': 0x300000, 'offset': 0xC000, 'size': 96},
        {'name': '.dynsym', 'type': 11, 'address': 0x310000, 'offset': 0xC100, 'size': 96},
        {'name': '.dynstr', 'type': 3, 'address': 0x320000, 'offset': 0xC200, 'size': 0x100},
    ]

    def _data(self):
        data = bytearray(0x10000)
        data[0x10:0x16] = b'\xff\x15' + struct.pack('<i', 10)
        return bytes(data)

    def _patch_sections(self, secs):
        return mock.patch.object(packet, 'sections', lambda data: secs)

    def test_read_va_refuses_negative_float_and_truncated(self):
        data = self._data()
        with self._patch_sections(self.SECTIONS):
            self.assertEqual(packet.read_va(data, 0x100010, 6).hex(), 'ff150a000000')
            self.assertEqual(packet.read_va(bytearray(data), 0x100010, 6),
                             packet.read_va(data, 0x100010, 6))
            for args in ((data, 0x100010, -1), (data, float(0x100010), 6),
                         (data, 0x100010, 6.0), (data, True, 6)):
                with self.assertRaises(ValueError):
                    packet.read_va(*args)
        short = [{'name': '.text', 'type': 1, 'address': 0x100000, 'offset': 0, 'size': 0x8000}]
        with self._patch_sections(short):
            with self.assertRaises(ValueError):
                packet.read_va(b'\x90' * 0x100, 0x107FF0, 16)

    def test_fixed_and_rip_target_refuse_short_input(self):
        data = self._data()
        with self._patch_sections(self.SECTIONS):
            self.assertIsNone(packet.fixed(data, 0x100010, 'ff15'))
            with self.assertRaises(ValueError):
                packet.fixed(data, 0x100010, '')
            with self.assertRaises(ValueError):
                packet.rip_target(data, 0x100010, b'\xff\x15', 5)

    def test_text_requires_exactly_one_text_section(self):
        data = self._data()
        with self._patch_sections([{'name': '.rodata', 'type': 1, 'address': 0x200000, 'offset': 0, 'size': 0x100}]):
            with self.assertRaises(ValueError):
                packet.text(data)
        dup = self.SECTIONS + [{'name': '.text', 'type': 1, 'address': 0x400000, 'offset': 0xD000, 'size': 0x100}]
        with self._patch_sections(dup):
            with self.assertRaises(ValueError):
                packet.text(data)

    def test_censuses_refuse_aliased_operands(self):
        data = self._data()
        with self._patch_sections(self.SECTIONS):
            with self.assertRaises(ValueError):
                packet.direct_calls(data, float(0x100000))
            with self.assertRaises(ValueError):
                packet.disp32_stores(data, -1)
            with self.assertRaises(ValueError):
                packet.disp32_stores(data, True)
        rela = [{'name': '.rela.dyn', 'type': 4, 'address': 0x300000, 'offset': 0xC000, 'size': 48}]
        with self._patch_sections(rela):
            with self.assertRaises(ValueError):
                packet.relative_relocations(b'\x00' * 0xC010)

    def test_frame_validates_reached_records_only(self):
        self.assertEqual(packet.frame([{'start': 0x1000, 'end': 0x2000}, {'start': 0x9000}], 0x1500), 0x1000)
        for fdes, va in (([{'end': 0x2000}], 0x1500), ([{'start': 0x1000}], 0x1500),
                         ([{'start': float(0x1000), 'end': 0x2000}], 0x1500),
                         ([{'start': 0x1000, 'end': float(0x2000)}], 0x1500),
                         ([(0x1000, 0x2000)], 0x1500), (None, 0x1500),
                         ([{'start': 0x1000, 'end': 0x2000}], float(0x1500))):
            with self.assertRaises(ValueError):
                packet.frame(fdes, va)

    def test_respelled_fde_fields_refuse(self):
        # A str-subclass key hash-equal to 'start'/'end' in an
        # fde record supplied that field to frame() through dict
        # lookup. Exact stored keys behave the same, and an
        # unreached record's respelled 'end' stays unread.
        class Resp(str):
            pass

        def respell(record, field):
            record = dict(record)
            record[Resp(field)] = record.pop(field)
            return record

        good = [{'start': 0x1000, 'end': 0x2000}, {'start': 0x9000}]
        self.assertEqual(packet.frame(good, 0x1500), 0x1000)
        with self.assertRaises(ValueError):
            packet.frame([respell(good[0], 'start'), good[1]], 0x1500)
        with self.assertRaises(ValueError):
            packet.frame([respell(good[0], 'end'), good[1]], 0x1500)
        self.assertEqual(packet.frame([good[0], {'start': 0x9000, Resp('end'): 0xA000}], 0x1500), 0x1000)

    def test_render_rejects_fabricated_values(self):
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        for bad in ({'a': b'x'}, {1: 'a'}, {'a': 1.5}, {'a': [{'b': b'x'}]}):
            with self.assertRaises(ValueError):
                packet.render(bad)

    def test_render_refuses_tuple_values(self):
        with self.assertRaises(ValueError):
            packet.render({'a': (1, 2)})

    def test_read_va_refuses_zero_size(self):
        data = self._data()
        with self._patch_sections(self.SECTIONS):
            for va in (0x100010, 0x108000):
                with self.assertRaises(ValueError):
                    packet.read_va(data, va, 0)

    def test_relative_relocations_refuse_duplicate_slot(self):
        rela = [{'name': '.rela.dyn', 'type': 4, 'address': 0x300000, 'offset': 0, 'size': 48}]
        entry = struct.pack('<QQq', 0x310000, 8, 0x1000)
        with self._patch_sections(rela):
            self.assertEqual(packet.relative_relocations(entry + struct.pack('<QQq', 0x310008, 8, 0x2000)),
                             {0x310000: 0x1000, 0x310008: 0x2000})
            with self.assertRaises(ValueError):
                packet.relative_relocations(entry + struct.pack('<QQq', 0x310000, 8, 0x2000))
            with self.assertRaises(ValueError):
                packet.relative_relocations(entry + entry)

    def test_text_refuses_nobits_text_section(self):
        data = self._data()
        nobits = [{'name': '.text', 'type': 8, 'address': 0x100000, 'offset': 0, 'size': 0x100}]
        with self._patch_sections(nobits):
            with self.assertRaises(ValueError):
                packet.text(data)


class FreezeSnapshotRenderCycleTest(unittest.TestCase):
    def test_render_refuses_cyclic_evidence(self):
        # Exact shapes were checked recursively with no cycle
        # tracking, so a cyclic exact dict/list died with
        # RecursionError, not ValueError.
        self.assertEqual(packet.render({'a': 1}), b'{\n  "a": 1\n}\n')
        shared = {'x': 1}
        self.assertEqual(
            packet.render({'a': shared, 'b': shared}),
            b'{\n  "a": {\n    "x": 1\n  },\n  "b": {\n    "x": 1\n  }\n}\n')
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
            'freeze_snapshot_115_alias_subject',
            root_dir / 'tools' / 'freeze_snapshot_115.py')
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
