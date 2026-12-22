"""Exact-shape controls for sections() in tools/timeout_pair_writers_static.py.

Importing the verifier is avoided: the test extracts sections()
(and its check() helper when present) via AST.
"""
import ast
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_sections():
    source = (ROOT / 'tools' / 'timeout_pair_writers_static.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [node for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name in ('sections', 'check')]
    namespace = {'struct': struct,
                 'REQUIRED_SECTIONS': ('.text', '.rodata', '.eh_frame')}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'timeout_pair_writers_static.py', 'exec'), namespace)
    return namespace['sections']


def synthetic_elf():
    shstr = b"\0.shstrtab\0"
    hdr = bytearray(64)
    hdr[:6] = b"\x7fELF\x02\x01"
    hdr[6] = 1
    struct.pack_into("<Q", hdr, 0x28, 64 + len(shstr))
    struct.pack_into("<HHH", hdr, 0x3a, 64, 2, 1)
    return (bytes(hdr) + shstr + bytes(64)
            + struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, 64,
                          len(shstr), 0, 0, 1, 0))


EXPECTED = ['', '.shstrtab']


class ExactBytesTests(unittest.TestCase):
    def test_sections_requires_exact_bytes(self):
        sections = load_sections()
        data = synthetic_elf()

        class SubBytes(bytes):
            pass

        for image in (bytearray(data), SubBytes(data), memoryview(data)):
            with self.subTest(image=type(image).__name__):
                with self.assertRaisesRegex(ValueError, 'exact bytes'):
                    sections(image)
        result = sections(data)
        names = (sorted(result.keys()) if isinstance(result, dict)
                 else [section['name'] for section in result])
        self.assertEqual(names, EXPECTED)


if __name__ == '__main__':
    unittest.main()
