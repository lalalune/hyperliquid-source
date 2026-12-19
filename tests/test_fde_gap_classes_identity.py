"""Identity controls for the fde_gap_classes objdump reader.

The banner, the raw instruction rows and the reference stream used to be
read by three ad-hoc regexes that skipped any line they missed: a truncated
final instruction, an uppercase-hex row or a second file-format header
vanished silently, `jzz`/`bnd jne`/the mixed `0x2000 <x>` target spelling
counted as references while `call 2000garbage` was dropped, duplicate and
non-monotonic stream sources double-counted, and any tool's first
--version line (LLVM's included, empty output crashing) attested the
decode. Canonical objdump output is the positive control throughout.
"""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import fde_gap_classes as g

ISLANDS = [{'start': 0x2000, 'end': 0x2010, 'gap_start': 0x2000, 'starts': {0x2000: 'endbr64'}},
           {'start': 0x3000, 'end': 0x3010, 'gap_start': 0x3000, 'starts': {}}]

VALID_DECODE = ('\n'
                '/work/hl-node:     file format elf64-x86-64\n'
                '\n'
                'Disassembly of section .text:\n'
                '\n'
                '0000000000001000 <.text>:\n'
                '    1000:\tf3 0f 1e fa          \tendbr64\n'
                '    1004:\t48 8b 05 c1 4f 00 00 \tmov    0x4fc1(%rip),%rax        # 5fd0 <x@plt+0x4b60>\n'
                '    100b:\t74 02                \tje     100f <x-0x1>\n'
                '    100d:\t66 90                \txchg   %ax,%ax\n'
                '    100f:\tc3                   \tret\n')


class ParseIdentityTests(unittest.TestCase):
    def test_canonical_decode_parses(self):
        rows = g.parse_instructions(VALID_DECODE)
        self.assertEqual([(r['va'], len(r['raw'])) for r in rows],
                         [(0x1000, 4), (0x1004, 7), (0x100b, 2), (0x100d, 2), (0x100f, 1)])
        self.assertEqual(rows[0]['text'], 'endbr64')

    def test_fragment_without_header_still_parses(self):
        rows = g.parse_instructions(' 1030:\tc3 \tret\n 1031:\t90 \tnop\n')
        self.assertEqual([r['va'] for r in rows], [0x1030, 0x1031])

    def test_malformed_rows_are_not_silently_skipped(self):
        for text in [
            ' 1030:\tc3 \tret\n 1031:\t90',                       # truncated final row
            ' 1030:\tc3 \tret\ngarbage line\n 1031:\t90 \tnop\n',
            ' 103A:\tc3 \tret\n',                                  # uppercase address
            ' 1030:\tC3 \tret\n',                                  # uppercase bytes
            ' 1030:\t' + '90 ' * 16 + '\tnop\n',                   # wider than MAX_INSN
            'bin: file format elf64-x86-64\n 1030:\tc3 \tret\n'
            'other: file format elf64-x86-64\n 1031:\t90 \tnop\n',  # second binary
            ' 1030:\tc3 ret\n',                                    # missing tab
            ' 1' + '0' * 16 + ':\tc3 \tret\n',                     # address >= 2**64
            ' 01030:\tc3 \tret\n',                                 # leading-zero address
            '',                                                    # empty decode
            '0000000000001030 <x>:\n',                             # label, no rows
            '0000000000001030 <x>:\n0000000000001030 <x>:\n 1030:\tc3 \tret\n',
            ' 1030:\tc3 \tret\n0000000000001031 <y>:\n',           # dangling label
            'Disassembly of section .text:\nDisassembly of section .text:\n 1030:\tc3 \tret\n',
            ' 1030:\tc3 \tret\n 1030:\tc3 \tret\n',                 # duplicate row
            ' 1030:\tc3 \t\n',                                     # empty text
            ' 1030: c3 \tret\n',                                   # space, not tab
        ]:
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    g.parse_instructions(text)


class StreamIdentityTests(unittest.TestCase):
    def test_canonical_stream_references(self):
        lines = ['',
                 '/work/hl-node:     file format elf64-x86-64',
                 '',
                 'Disassembly of section .text:',
                 '',
                 '0000000000001000 <.text>:',
                 '    1000:\tcall   2000 <x+0x10>',
                 '    1005:\tbnd jmp 2004',
                 '    100a:\tjne    2010 <y>',          # island end: not inside
                 '    100c:\tlea    0x1ff4(%rip),%rdi        # 3000 <z>',
                 '    1013:\tcall   *0x10(%rip)        # 2008',
                 '    1019:\tmov    $0x2000,%eax',
                 '    101e:\tjmp    0x2004',
                 '    1020:\tlea    0x0(%rip),%rax        # 0x3008',
                 '    1027:\tcall   *%rax',
                 '    1029:\tret']
        found = g.stream_references(lines, ISLANDS)
        self.assertEqual([(r['source'], r['target'], r['kind']) for r in found],
                         [(0x1000, 0x2000, 'call'), (0x1005, 0x2004, 'jump'),
                          (0x100c, 0x3000, 'rip'), (0x1013, 0x2008, 'rip'),
                          (0x101e, 0x2004, 'jump'), (0x1020, 0x3008, 'rip')])

    def test_malformed_stream_is_not_silently_dropped_or_counted(self):
        for lines in [
            [' 1000:\tcall 2000garbage'],
            [' 1000:\tcall 0x2000 <x>'],               # mixed target spelling
            [' 1000:\tjzz 2000'],                      # nonsense mnemonic
            [' 1000:\tloopx 2000'],
            [' 1000:\tcall 2000 <x'],                  # unclosed symbol
            [' 1000:\tcall 2000 <x> garbage'],         # trailing junk
            [' 1000:\tcall 2000', ' 1000:\tcall 2000'],  # duplicate source
            [' 1005:\tcall 2000', ' 1000:\tcall 2000'],  # non-monotonic
            [' 1000:\tcall 002000'],                   # leading-zero target
            [' 1000:\tbnd jne 2000'],                  # bnd only call/jmp
            [' 1000:\tnotrack call 2000'],             # notrack only jmp
            ['garbage', ' 1000:\tcall 2000'],
            [' 1000:\tlea 0x0(%rip),%rax # 0x2000 <x>'],
            [' 1000:\tlea 0x0(%rip),%rax # 2000 <x> junk'],
            [' 1000:\tlea 0x0(%rip),%rax'],            # RIP without target comment
            [' 1000:\tmov $0x1,%eax # 2000'],          # comment without RIP operand
            [' 1000:\tcall'],                          # branch without target
            [],                                        # empty stream
            ['0000000000001000 <.text>:'],             # header/label only
        ]:
            with self.subTest(lines=lines):
                with self.assertRaises(ValueError):
                    g.stream_references(lines, ISLANDS)


class BannerIdentityTests(unittest.TestCase):
    def fake_objdump(self, body):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        tool = Path(directory.name) / 'objdump'
        tool.write_text('#!/bin/sh\n' + body, encoding='utf-8')
        tool.chmod(0o755)
        return str(tool)

    def test_canonical_banner_attests(self):
        tool = self.fake_objdump("printf '%s\\n' 'GNU objdump (GNU Binutils for Ubuntu) 2.42' 'Copyright'\n")
        self.assertEqual(g.objdump_version(tool), 'GNU objdump (GNU Binutils for Ubuntu) 2.42')

    def test_non_gnu_or_empty_banner_attests_nothing(self):
        for body in ["printf '%s\\n' 'LLVM objdump version 18.1.3'\n",
                     "printf '%s\\n' 'hello'\n",
                     "printf '%s\\n' 'GNU objdump (GNU Binutils) 2.42evil'\n",
                     "printf '%s\\n' 'GNU readelf (GNU Binutils) 2.42'\n",
                     'exit 0\n',
                     "printf '%s\\n' 'GNU objdump (GNU Binutils) 2.42'; exit 1\n"]:
            with self.subTest(body=body):
                with self.assertRaises(ValueError):
                    g.objdump_version(self.fake_objdump(body))


if __name__ == '__main__':
    unittest.main()
