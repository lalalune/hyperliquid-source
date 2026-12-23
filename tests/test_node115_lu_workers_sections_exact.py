"""Exact-shape controls for section_headers() in tools/node115_lu_workers.py.

Importing the verifier is avoided: the test extracts section_headers()
(and its check() helper when present) via AST.
"""
import ast
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_section_headers():
    source = (ROOT / 'tools' / 'node115_lu_workers.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [node for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name in ('section_headers', 'check')]
    namespace = {'struct': struct,
                 'REQUIRED_SECTIONS': ('.text', '.rodata', '.eh_frame')}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'node115_lu_workers.py', 'exec'), namespace)
    return namespace['section_headers']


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
    def test_section_headers_requires_exact_bytes(self):
        section_headers = load_section_headers()
        data = synthetic_elf()

        class SubBytes(bytes):
            pass

        for image in (bytearray(data), SubBytes(data), memoryview(data)):
            with self.subTest(image=type(image).__name__):
                with self.assertRaisesRegex(ValueError, 'exact bytes'):
                    section_headers(image)
        result = section_headers(data)
        names = (sorted(result.keys()) if isinstance(result, dict)
                 else [section['name'] for section in result])
        self.assertEqual(names, EXPECTED)


if __name__ == '__main__':
    unittest.main()
