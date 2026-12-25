"""Exact-shape controls for parse_sections() in tools/cli_info_dispatch.py.

Importing the verifier is avoided: the test extracts parse_sections()
(and its check() helper when present) via AST.
"""
import ast
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_parse_sections():
    source = (ROOT / 'tools' / 'cli_info_dispatch.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [node for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name in ('parse_sections', 'check')]
    namespace = {'struct': struct,
                 'REQUIRED_SECTIONS': ('.text', '.rodata', '.eh_frame')}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'cli_info_dispatch.py', 'exec'), namespace)
    return namespace['parse_sections']


def synthetic_elf():
    names = [b'', b'.text', b'.rodata', b'.eh_frame', b'.shstrtab']
    shstr = b'\0'
    offsets = [0]
    for name in names[1:]:
        offsets.append(len(shstr))
        shstr += name + b'\0'
    hdr = bytearray(64)
    hdr[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HH', hdr, 16, 2, 62)
    struct.pack_into('<Q', hdr, 0x28, 64 + len(shstr))
    struct.pack_into('<HHH', hdr, 0x3a, 64, 5, 4)
    sections = bytes(64)
    for i in range(1, 5):
        sections += struct.pack(
            '<IIQQQQIIQQ', offsets[i], 3 if i == 4 else 1, 0, 0,
            64 if i == 4 else 0, len(shstr) if i == 4 else 0, 0, 0, 1, 0)
    return bytes(hdr) + shstr + sections


EXPECTED = ['', '.eh_frame', '.rodata', '.shstrtab', '.text']


class ExactBytesTests(unittest.TestCase):
    def test_parse_sections_requires_exact_bytes(self):
        parse_sections = load_parse_sections()
        data = synthetic_elf()

        class SubBytes(bytes):
            pass

        for image in (bytearray(data), SubBytes(data), memoryview(data)):
            with self.subTest(image=type(image).__name__):
                with self.assertRaisesRegex(ValueError, 'exact bytes'):
                    parse_sections(image)
        result = parse_sections(data)
        names = (sorted(result.keys()) if isinstance(result, dict)
                 else [section['name'] for section in result])
        self.assertEqual(names, EXPECTED)


if __name__ == '__main__':
    unittest.main()
