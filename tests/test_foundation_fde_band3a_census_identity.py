'''Identity-reader tests for the node #115 FDE band 3a census checker.'''
import copy
import hashlib
import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools' / 'foundation_fde_band3a_census.py'
SPEC = importlib.util.spec_from_file_location(
    'foundation_fde_band3a_census_identity', TOOL)
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)

SECTIONS = '''There are 3 section headers, starting at offset 0x1000:

Section Headers:
  [Nr] Name              Type            Address          Off    Size   ES Flg Lk Inf Al
  [ 0]                   NULL            0000000000000000 000000 000000 00      0   0  0
  [ 1] .text             PROGBITS        0000000001419300 1418300 4fd7700 00  AX  0   0 16
  [ 2] .eh_frame         PROGBITS        00000000064f0000 64e0000 a00000 00   A  0   0  8
Key to Flags:
  W (write), A (alloc), X (execute), M (merge), S (strings), I (info),
  L (link order), O (extra OS processing required), G (group), T (TLS),
  C (compressed), x (unknown), o (OS specific), E (exclude),
  D (mbind), l (large), p (processor specific)
'''

CIE = '00000000 0000000000000014 00000000 CIE'
FDE1 = ('00000018 0000000000000050 0000001c FDE cie=00000000 '
        'pc=0000000003a011d0..0000000003a01c63')
FDE2 = ('0000006c 0000000000000050 00000070 FDE cie=00000000 '
        'pc=0000000003a01c70..0000000003a02f72')
FRAMES = ('Contents of the .eh_frame section:\n\n\n' + CIE + '\n'
          '  Version:               1\n\n' + FDE1 + '\n'
          '  DW_CFA_nop\n\n' + FDE2 + '\n  DW_CFA_nop\n\n'
          '000000c0 ZERO terminator\n\n')
ROWS = [(0x3a011d0, 0x3a01c63, FDE1), (0x3a01c70, 0x3a02f72, FDE2)]
RECORDS = [
    ['0x3a011d0', '0x3a01c63', 0x3a01c63 - 0x3a011d0, 'a' * 64, 577],
    ['0x3a01c70', '0x3a02f72', 0x3a02f72 - 0x3a01c70, 'b' * 64, 914],
]
EVIDENCE = {
    'target_sha256': CHECKER.TARGET_SHA256,
    'target_size': CHECKER.TARGET_SIZE,
    'packet': CHECKER.PACKET_NAME,
    'band': {'start': '0x3a00000', 'end': '0x3a40000'},
    'fde_count': 2,
    'fdes': RECORDS,
}
OBJDUMP = ('\n/target:     file format elf64-x86-64\n\n\n'
           'Disassembly of section .text:\n\n'
           '0000000000001000 <fn>:\n'
           '    1000:\t48 89 c0          \tmov %rax,%rax\n'
           '    1003:\t00 \n'
           '    1004:\tcc                \tint3\n')
WINDOW = ('0000000003a15a60 <anchor>:\n'
          ' 3a15a60:\t41 57                \tpush   %r15\n'
          ' 3a15a62:\t41 56                \tpush   %r14\n'
          ' 3a15a64:\t53                   \tpush   %rbx\n'
          ' 3a15a65:\t48 81 ec b0 00 00 00 \tsub    $0xb0,%rsp\n')
SMALLEST = ['0x3a15a60', '0x3a15d9e', 830, 'c' * 64, 185]


class SectionIdentity(unittest.TestCase):
    def test_synthetic_table_derives_text(self):
        self.assertEqual(CHECKER.text_section_from(SECTIONS),
                         CHECKER.TEXT_SECTION)

    def test_section_mutations_rejected(self):
        mutations = [
            SECTIONS.replace('PROGBITS        0000000001419300',
                             'NOBITS          0000000001419300'),
            SECTIONS.replace('00  AX', '00  WA'),
            SECTIONS.replace('00  AX', '00   A'),
            SECTIONS.replace('.eh_frame', '.text'),
            SECTIONS.replace('PROGBITS        00000000064f0000', 'BOGUS'),
            SECTIONS.replace('0000000001419300', '000000000141930A'),
            SECTIONS.replace('There are 3', 'There are 4'),
            SECTIONS.replace('[ 2]', '[ 3]'),
            'junk ] .text PROGBITS 0000000001419300 1418300 4fd7700\n'
            + SECTIONS,
            SECTIONS.replace(' 0 16\n', ' 0 15\n'),
        ]
        for text in mutations:
            with self.assertRaises(AssertionError):
                CHECKER.text_section_from(text)


class FrameIdentity(unittest.TestCase):
    def test_synthetic_stream_derives_band_rows(self):
        self.assertEqual(CHECKER.parse_frame_records(FRAMES), ROWS)
        self.assertTrue(CHECKER.check_band(
            ROWS, CHECKER.TEXT_SECTION[0], CHECKER.TEXT_SECTION[2]))

    def test_frame_mutations_rejected(self):
        mutations = [
            FRAMES.replace(FDE1, 'garbage FDE cie=zzzz '
                           'pc=3A011D0..3A01C63 trailing'),
            FRAMES.replace('cie=00000000 pc=0000000003a01c70',
                           'cie=00000018 pc=0000000003a01c70'),
            FRAMES.replace('0000006c 0000000000000050 00000070',
                           '0000006c 0000000000000050 00000071'),
            FRAMES.replace('pc=0000000003a01c70', 'pc=0000000003a011d0'),
            FRAMES.replace('000000c0 ZERO terminator\n', ''),
            FRAMES.replace('00000018 0000000000000050',
                           '0000001c 0000000000000050'),
            FRAMES.replace('pc=0000000003a011d0..0000000003a01c63',
                           'pc=0000000003A011D0..0000000003A01C63'),
            FRAMES + 'trailing junk\n',
        ]
        for text in mutations:
            with self.assertRaises(AssertionError):
                CHECKER.parse_frame_records(text)

    def test_check_band_rejects_bool_and_line_mismatch(self):
        bad = [(True, ROWS[0][1], ROWS[0][2])] + ROWS[1:]
        with self.assertRaises(AssertionError):
            CHECKER.check_band(bad, *CHECKER.TEXT_SECTION[::2])
        bad = [(ROWS[0][0], ROWS[0][1], FDE2)] + ROWS[1:]
        with self.assertRaises(AssertionError):
            CHECKER.check_band(bad, *CHECKER.TEXT_SECTION[::2])


class ObjdumpIdentity(unittest.TestCase):
    def test_contiguous_rows_count_instructions(self):
        count, decoded = CHECKER.parse_objdump(OBJDUMP, 0x1000, 0x1005)
        self.assertEqual(count, 2)
        self.assertEqual(decoded.hex(), '4889c000cc')
        with patch.object(CHECKER, 'run', return_value=OBJDUMP):
            self.assertEqual(
                CHECKER.instruction_count(Path('x'), 0x1000, 0x1005), 2)

    def test_objdump_mutations_rejected(self):
        mutations = [
            OBJDUMP.replace('1004:', '1005:'),          # gap
            OBJDUMP.replace('1004:', '1000:'),          # duplicate
            OBJDUMP.replace('1000:', '9999:'),          # outside range
            OBJDUMP.replace('48 89 c0', '48 89 C0'),    # uppercase bytes
            OBJDUMP.replace('mov %rax,%rax', ''),       # empty mnemonic
            OBJDUMP + 'junk line\n',
            OBJDUMP.replace('0000000000001000 <fn>:',
                            '0000000000002000 <fn>:'),
        ]
        for text in mutations:
            with self.assertRaises(AssertionError):
                CHECKER.parse_objdump(text, 0x1000, 0x1005)
        with self.assertRaises(AssertionError):  # continuation first
            CHECKER.parse_objdump(' 1000:\t00 \n', 0x1000, 0x1001)
        with self.assertRaises(AssertionError):  # short of the range end
            CHECKER.parse_objdump(OBJDUMP, 0x1000, 0x1006)


class PacketIdentity(unittest.TestCase):
    def test_evidence_identity_accepts_exact_packet(self):
        self.assertTrue(CHECKER.validate(
            copy.deepcopy(RECORDS), copy.deepcopy(EVIDENCE)))
        self.assertEqual(CHECKER.parse_evidence(json.dumps(EVIDENCE)),
                         EVIDENCE)

    def test_evidence_mutations_rejected(self):
        def mutated(fn):
            evidence = copy.deepcopy(EVIDENCE)
            fn(evidence)
            return evidence
        cases = [
            mutated(lambda e: e.update(extra=1)),
            mutated(lambda e: e.update(target_size=float(e['target_size']))),
            mutated(lambda e: e.update(fde_count=2.0)),
            mutated(lambda e: e.update(fde_count=True)),
            mutated(lambda e: e['band'].update(start='0X3A00000')),
            mutated(lambda e: e['band'].update(extra='x')),
            mutated(lambda e: e.update(fdes=list(reversed(e['fdes'])))),
            mutated(lambda e: e['fdes'][0].__setitem__(4, True)),
            mutated(lambda e: e['fdes'][0].__setitem__(2, 2707.0)),
            mutated(lambda e: e['fdes'][0].__setitem__(0, '0x03a011d0')),
            mutated(lambda e: e['fdes'][0].__setitem__(3, 'A' * 64)),
        ]
        for evidence in cases:
            with self.assertRaises(AssertionError):
                CHECKER.validate(copy.deepcopy(RECORDS), evidence)
        with self.assertRaises(AssertionError):  # duplicate JSON key
            CHECKER.parse_evidence(
                '{"packet": "x", "packet": "%s"}' % CHECKER.PACKET_NAME)
        with self.assertRaises(AssertionError):  # NaN
            CHECKER.parse_evidence(json.dumps(EVIDENCE).replace(
                str(CHECKER.TARGET_SIZE), 'NaN'))

    def test_frames_text_is_exact(self):
        text = FDE1 + '\n' + FDE2 + '\n'
        self.assertTrue(CHECKER.validate_frames(text, ROWS))
        for bad in ('\n' + text, text + '\n', FDE1 + '  \n' + FDE2 + '\n',
                    FDE2 + '\n' + FDE1 + '\n', text.rstrip('\n')):
            with self.assertRaises(AssertionError):
                CHECKER.validate_frames(bad, ROWS)

    def test_window_requires_full_prologue(self):
        with patch.object(CHECKER, 'text_section',
                          return_value=CHECKER.TEXT_SECTION), \
                patch.object(CHECKER, 'prologue_bytes',
                             return_value=['41', '57', '41', '56', '53',
                                           '48']):
            self.assertTrue(CHECKER.validate_window(WINDOW, SMALLEST))
            for bad in ('', 'xx3a15a60yy\n 3a15a60:\t41\tpush\n',
                        WINDOW.replace('41 57', '00 00'),
                        WINDOW.replace('3a15a62:', '3a15a63:'),
                        WINDOW.replace('0000000003a15a60',
                                       '0000000003a15a61')):
                with self.assertRaises(AssertionError):
                    CHECKER.validate_window(bad, SMALLEST)

    def test_manifest_is_exact_sorted_set(self):
        with tempfile.TemporaryDirectory() as temp:
            packet = Path(temp)
            names = ['README.md', 'evidence.json', 'frames.txt',
                     'window.txt']
            for name in names:
                (packet / name).write_text(name + '\n', encoding='utf-8')
            lines = ['%s  %s' % (hashlib.sha256(
                (packet / name).read_bytes()).hexdigest(), name)
                for name in sorted(names)]
            (packet / 'MANIFEST.sha256').write_text(
                '\n'.join(lines) + '\n', encoding='utf-8')
            CHECKER.check_manifest(packet)
            for bad in ('\n'.join(reversed(lines)) + '\n',
                        lines[0] + '\n' + '\n'.join(lines) + '\n',
                        '\n' + '\n'.join(lines) + '\n',
                        '\n'.join(lines) + '\n\n',
                        '\n'.join(lines).replace('  README', ' README')
                        + '\n'):
                (packet / 'MANIFEST.sha256').write_text(
                    bad, encoding='utf-8')
                with self.assertRaises(AssertionError):
                    CHECKER.check_manifest(packet)


@unittest.skipUnless(shutil.which('readelf') and shutil.which('objdump'),
                     'binutils not available')
class RealBinaryControls(unittest.TestCase):
    def test_real_binaries_parse_through_readers(self):
        for path in ('/bin/ls', '/usr/bin/python3.12'):
            if not Path(path).is_file():
                continue
            sections = subprocess.run(
                ['readelf', '--wide', '--section-headers', path],
                capture_output=True, text=True, check=True).stdout
            va, _off, size = CHECKER.text_section_from(sections)
            frames = subprocess.run(
                ['readelf', '--wide', '--debug-dump=frames', path],
                capture_output=True, text=True, check=True).stdout
            rows = CHECKER.parse_frame_records(frames)
            self.assertTrue(rows)
            start, end, _line = next(
                row for row in rows if va <= row[0] < row[1] <= va + size)
            count = CHECKER.instruction_count(Path(path), start, end)
            self.assertGreater(count, 0)


if __name__ == '__main__':
    unittest.main()
