"""Fail-closed .rela.dyn census for tools/insert_return_static.py.

Extracts check()/rela_entries() via AST and stubs sections(), so the
pinned artifact is not needed.
"""
import ast
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(secs):
    source = (ROOT / 'tools' / 'insert_return_static.py').read_text(
        encoding='utf-8')
    tree = ast.parse(source)
    body = [n for n in tree.body if isinstance(n, ast.FunctionDef)
            and n.name in ('check', 'rela_entries')]
    ns = {'struct': struct, 'sections': lambda data: secs}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'insert_return_static.py', 'exec'), ns)
    return ns['rela_entries']


def entry(off, typ=8, add=0x1234):
    return struct.pack('<QQq', off, typ, add)


def sec(offset, size, typ=4):
    return {'name': '.rela.dyn', 'type': typ,
            'offset': offset, 'size': size}


class RelaEntriesExactTests(unittest.TestCase):
    def test_genuine_table(self):
        data = entry(0x1000) + entry(0x2000, 8, 0x99)
        self.assertEqual(load([sec(0, len(data))])(data),
                         {0x1000: (8, 0, 0x1234),
                          0x2000: (8, 0, 0x99)})

    def test_truncated_tail_refused(self):
        data = entry(0x1000) + b'\x00' * 10
        with self.assertRaisesRegex(ValueError, 'truncated'):
            load([sec(0, len(data))])(data)

    def test_duplicate_offset_refused(self):
        data = entry(0x1000, 8, 0x1111) + entry(0x1000, 8, 0x2222)
        with self.assertRaisesRegex(ValueError, 'duplicate relocation'):
            load([sec(0, len(data))])(data)

    def test_wrong_section_type_refused(self):
        data = entry(0x1000)
        with self.assertRaisesRegex(ValueError, 'SHT_RELA'):
            load([sec(0, len(data), typ=1)])(data)

    def test_duplicate_section_refused(self):
        data = entry(0x1000) + entry(0x2000)
        with self.assertRaisesRegex(ValueError, 'duplicate .rela.dyn'):
            load([sec(0, 24), sec(24, 24)])(data)


if __name__ == '__main__':
    unittest.main()
