"""Exact-bytes controls for parse_sections() in tools/node115_lu_grant_callers.py.

Importing the verifier is avoided: the test extracts parse_sections() via AST.
"""
import ast
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_parse_sections():
    source = (ROOT / 'tools' / 'node115_lu_grant_callers.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [node for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == 'parse_sections']
    namespace = {'struct': struct}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'node115_lu_grant_callers.py', 'exec'), namespace)
    return namespace['parse_sections']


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
        sections = result[0] if isinstance(result, tuple) else result
        self.assertEqual(sorted(sections.keys()), ['', '.shstrtab'])


if __name__ == '__main__':
    unittest.main()
