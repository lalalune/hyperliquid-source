import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import foundation_fde_band3c_census as census

GNU_OUTPUT = (
    '\nartifacts/node/115/hl-node:     file format elf64-x86-64\n\n\n'
    'Disassembly of section .text:\n\n'
    '0000000003aa8840 <.text+0x268f540>:\n'
    '    3aa8840:\t0f b6 07             \tmovzbl (%rdi),%eax\n')
LLVM_OUTPUT = (
    '\nartifacts/node/115/hl-node:\tfile format elf64-x86-64\n\n'
    'Disassembly of section .text:\n\n'
    '0000000001419300 <.text>:\n'
    ' 3aa8840: 0f b6 07                     \tmovzbl\t(%rdi), %eax\n')
EVIDENCE = {
    'packet': census.PACKET_NAME, 'fde_count': 2,
    'text': {'address': '0x1419300', 'offset': '0x1418300', 'size': '0x4fd7700'},
    'smallest': {'start': '0x3aa8840', 'end': '0x3aa8843', 'body_size': 3,
                 'prologue_hex': '0fb607'},
}
FRAMES = ('# Raw .eh_frame FDE records for starts in band 3c\n'
          'fde=0x1233a84 cie=0x103d604 range=0x3a81220..0x3a82390 bytes=8 '
          'fde_raw=0400000084641f00\n')
TOOLS = {'python': '3.14.3', 'objdump_version': 'Apple LLVM version 21.0.0',
         'objdump_invocation': 'objdump -d --start-address=<FDE start> --stop-address=<FDE end>',
         'parser': 'tools/elf_index.py + tools/fde_extents.py'}
WINDOW = ('smallest_fde=0x3aa8840..0x3aa8843\nprologue_hex=0fb607\n'
          'objdump_output:\n' + LLVM_OUTPUT)


def write_packet(root, evidence_text=None, tools=None, window=WINDOW,
                 readme=True, nested=False, unsorted=False, extra=False):
    packet = Path(root)
    packet.mkdir(parents=True, exist_ok=True)
    (packet / 'evidence.json').write_text(
        evidence_text if evidence_text is not None
        else json.dumps(EVIDENCE, indent=2) + '\n', encoding='utf-8')
    (packet / 'frames.txt').write_text(FRAMES, encoding='utf-8')
    (packet / 'window.txt').write_text(window, encoding='utf-8')
    (packet / 'tools.json').write_text(
        json.dumps(tools if tools is not None else TOOLS, indent=2) + '\n',
        encoding='utf-8')
    if readme:
        (packet / 'README.md').write_text('# packet\n', encoding='utf-8')
    if extra:
        (packet / 'extra.txt').write_text('extra\n', encoding='utf-8')
    if nested:
        (packet / 'sub').mkdir(exist_ok=True)
        (packet / 'sub' / 'evil.txt').write_text('evil\n', encoding='utf-8')
    names = sorted(path.name for path in sorted(packet.iterdir()) if path.is_file())
    if unsorted:
        names = list(reversed(names))
    (packet / 'MANIFEST.sha256').write_text(''.join(
        '%s  %s\n' % (hashlib.sha256((packet / name).read_bytes()).hexdigest(), name)
        for name in names), encoding='utf-8')
    return packet


class ObjdumpReader(unittest.TestCase):
    def test_contiguous_rows_with_continuation(self):
        addresses, byte_count = census.parse_objdump(
            '  1000: 48 0f 6e c0        movd   %eax,%mm0\n'
            '  1004: 01 02 03 04\n'
            '  1008: cc                 int3\n')
        self.assertEqual(addresses, [0x1000, 0x1008])
        self.assertEqual(byte_count, 9)

    def test_gnu_seven_byte_row_has_one_padding_space(self):
        # The #115 instruction at 0x3a7d0da fills GNU objdump's byte column.
        addresses, byte_count = census.parse_objdump(
            ' 3a7d0da:\t48 81 ec c8 00 00 00 \tsub    $0xc8,%rsp\n')
        self.assertEqual((addresses, byte_count), ([0x3a7d0da], 7))

    def test_malformed_rows_are_rejected(self):
        for text in (
                '  1000: 48 90  !!!junk!!!\n',
                '  100A: 48 90  nop\n',
                '  01000: 48 90  nop\n',
                '  1000: 48 90  nop\n  1000: 48 90  nop\n',
                '  1000: 48 90  nop\n  2000: 48 90  nop\n',
                'garbage\n  1000: 48 90  nop\n',
                '  1000: 48 90\n',
                '  1000: 48 90  nop\n\n  1002: 90  nop\n',
                '  1000: ' + '90 ' * 16 + ' nop\n'):
            with self.assertRaises(AssertionError, msg=text):
                census.parse_objdump(text)

    def test_gnu_and_llvm_outputs(self):
        for output in (GNU_OUTPUT, LLVM_OUTPUT):
            rows = census._read_objdump_output(
                output, 0x3AA8840, 0x3AA8843,
                display_path='artifacts/node/115/hl-node',
                text_address=0x1419300)
            self.assertEqual(rows, [(0x3AA8840, bytes.fromhex('0fb607'), True)])

    def test_output_identity_is_checked(self):
        for output in (
                GNU_OUTPUT.replace('hl-node', 'other-node'),
                GNU_OUTPUT.replace('section .text', 'section .init'),
                GNU_OUTPUT.replace('0000000003aa8840', '0000000003aa9000'),
                GNU_OUTPUT + 'garbage\n',
                GNU_OUTPUT.replace('movzbl', '!!!junk!!!')):
            with self.assertRaises(AssertionError, msg=output):
                census._read_objdump_output(
                    output, 0x3AA8840, 0x3AA8843,
                    display_path='artifacts/node/115/hl-node',
                    text_address=0x1419300)


class SectionAndRecordIdentity(unittest.TestCase):
    def sections(self, text_flags=0x6, frame_flags=0x2, text_type=1, duplicate=False):
        rows = [
            {'name': '.text', 'type': text_type, 'flags': text_flags,
             'address': 0x1000, 'offset': 0, 'size': 0x100},
            {'name': '.eh_frame', 'type': 1, 'flags': frame_flags,
             'address': 0x2000, 'offset': 0x100, 'size': 0x100},
        ]
        if duplicate:
            rows.append({'name': '.text', 'type': 8, 'flags': 0x6,
                         'address': 0x3000, 'offset': 0, 'size': 0x10})
        return rows

    def test_section_identity(self):
        with mock.patch.object(census, 'sections', return_value=self.sections()):
            _, text, frames = census.target_sections(b'')
        self.assertEqual((text['address'], frames['address']), (0x1000, 0x2000))
        for kwargs in ({'text_flags': 0x3}, {'text_flags': 0x2},
                       {'frame_flags': 0x6}, {'text_type': 11},
                       {'duplicate': True}):
            with mock.patch.object(census, 'sections',
                                   return_value=self.sections(**kwargs)):
                with self.assertRaises(AssertionError, msg=str(kwargs)):
                    census.target_sections(b'')

    def test_checked_rows_record_identity(self):
        text = {'address': 0x3A00000, 'size': 0x100000}
        frames = {'address': 0x1000000, 'size': 0x100000}
        good = [{'start': 0x3A80000, 'end': 0x3A80010,
                 'fde': 0x1010000, 'cie': 0x1001000}]
        with mock.patch.object(census, 'eh_frame_records', return_value=([], good)):
            self.assertEqual(census.checked_rows(b'', [], text, frames), good)
        for rows in (
                [dict(good[0], fde=0xDEAD000)],
                [dict(good[0], cie=0xBEEF000)],
                [dict(good[0], cie=good[0]['fde'])],
                [good[0], dict(good[0], start=0x3A80020, end=0x3A80030)]):
            with mock.patch.object(census, 'eh_frame_records',
                                   return_value=([], rows)):
                with self.assertRaises(AssertionError, msg=str(rows)):
                    census.checked_rows(b'', [], text, frames)

    def test_record_bytes_minimum_length(self):
        section = {'address': 0, 'offset': 0, 'size': 16}
        self.assertEqual(
            census.record_bytes(b'\x04\x00\x00\x00\x00\x00\x00\x00', section, 0),
            b'\x04\x00\x00\x00\x00\x00\x00\x00')
        with self.assertRaises(AssertionError):
            census.record_bytes(b'\x01\x00\x00\x00\xff' + b'\x00' * 10, section, 0)


class PacketIdentity(unittest.TestCase):
    def verify(self, packet):
        with mock.patch.object(census, 'derive',
                               return_value=(EVIDENCE, FRAMES, WINDOW, TOOLS)):
            return census.verify(packet, '/nonexistent')

    def test_synthetic_packet_verifies(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(self.verify(write_packet(temp))['fde_count'], 2)

    def test_evidence_spellings_are_rejected(self):
        canonical = json.dumps(EVIDENCE, indent=2) + '\n'
        for text in (
                canonical.replace('"fde_count": 2', '"fde_count": 2.0'),
                canonical.replace('"fde_count": 2', '"fde_count": true'),
                canonical.replace('"fde_count": 2',
                                  '"fde_count": 999, "fde_count": 2'),
                canonical.replace('"fde_count": 2', '"fde_count": NaN')):
            with tempfile.TemporaryDirectory() as temp:
                with self.assertRaises(AssertionError, msg=text):
                    self.verify(write_packet(temp, evidence_text=text))

    def test_packet_shape_is_rejected(self):
        cases = (
            {'tools': {'objdump_version': 'total junk',
                       'parser': 'tools/elf_index.py + tools/fde_extents.py', 'extra': 1}},
            {'readme': False},
            {'nested': True},
            {'unsorted': True},
            {'extra': True},
            {'window': WINDOW + 'GARBAGE AFTER\n'},
            {'window': WINDOW.replace('prologue_hex=0fb607',
                                      'prologue_hex=0fb607\nprologue_hex=ffffff')},
        )
        for kwargs in cases:
            with tempfile.TemporaryDirectory() as temp:
                with self.assertRaises(AssertionError, msg=str(kwargs)):
                    self.verify(write_packet(temp, **kwargs))

    def test_saved_packet_readers(self):
        evidence = census._exact_json(
            (census.PACKET / 'evidence.json').read_text(encoding='utf-8'),
            'evidence.json')
        self.assertEqual(evidence['fde_count'], 214)
        self.assertIs(type(evidence['fde_count']), int)
        self.assertTrue(census.verify_window(census.PACKET, evidence))
        self.assertTrue(census.verify_manifest(census.PACKET))
        tools = census._read_tools(
            (census.PACKET / 'tools.json').read_text(encoding='utf-8'))
        self.assertEqual(tools['parser'], 'tools/elf_index.py + tools/fde_extents.py')


if __name__ == '__main__':
    unittest.main()
