"""Section-identity controls for assembled_record_readers_static (#44578).

read() must not serve bytes from an SHT_NULL row or stop at a too-short
overlapping section, and _relocations() must not fabricate an entry from
a partial trailing record or a non-RELA namesake. Functions are extracted
via AST with sections() stubbed, as in the read_exact test.
"""
import ast
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(sections):
    source = (ROOT / 'tools' / 'assembled_record_readers_static.py').read_text(encoding='utf-8')
    tree = ast.parse(source)
    body = [n for n in tree.body if isinstance(n, ast.FunctionDef)
            and n.name in ('read', '_relocations')]
    ns = {'sections': lambda data: sections, 'struct': struct}
    exec(compile(ast.Module(body=body, type_ignores=[]),
                 'assembled_record_readers_static.py', 'exec'), ns)
    return ns['read'], ns['_relocations']


def sec(name, typ, address, offset, size, flags=2):
    return {'name': name, 'type': typ, 'flags': flags,
            'address': address, 'offset': offset, 'size': size}


class ReadSectionIdentityTests(unittest.TestCase):
    def test_null_section_does_not_shadow_real_section(self):
        data = bytes(range(64))
        read, _ = load([
            sec('', 0, 0x1000, 32, 16),          # SHT_NULL, no file bytes
            sec('.text', 1, 0x1000, 0, 16),
        ])
        self.assertEqual(read(data, 0x1000, 4), (0, bytes([0, 1, 2, 3])))

    def test_short_overlapping_section_does_not_block_later_section(self):
        data = bytes(range(64))
        read, _ = load([
            sec('.text', 1, 0x1000, 32, 2),      # too short for the span
            sec('.text', 1, 0x1000, 0, 16),
        ])
        self.assertEqual(read(data, 0x1000, 4), (0, bytes([0, 1, 2, 3])))

    def test_span_past_data_end_refuses_instead_of_short_read(self):
        data = bytes(range(16))
        read, _ = load([sec('.text', 1, 0x1000, 8, 16)])
        with self.assertRaises(ValueError):
            read(data, 0x1000, 16)

    def test_unmapped_still_refuses(self):
        read, _ = load([sec('.text', 1, 0x1000, 0, 16)])
        with self.assertRaises(ValueError):
            read(bytes(64), 0x2000, 4)


class RelocationSectionIdentityTests(unittest.TestCase):
    def _data(self):
        entry = struct.pack('<QQq', 0x64e1480, (7 << 32) | 8, -16)
        return entry + b'\xaa' * 32

    def test_partial_trailing_entry_refuses(self):
        data = self._data()
        _, rel = load([sec('.rela.dyn', 4, 0, 0, 25, flags=2)])
        with self.assertRaises(ValueError):
            rel(data)

    def test_null_namesake_does_not_shadow_real_rela(self):
        data = self._data()
        _, rel = load([
            sec('.rela.dyn', 0, 0, 24, 24, flags=0),
            sec('.rela.dyn', 4, 0, 0, 24),
        ])
        self.assertEqual(rel(data), {0x64e1480: {'type': 8, 'symbol': 7, 'addend': -16}})

    def test_missing_rela_refuses_with_value_error(self):
        _, rel = load([sec('.text', 1, 0, 0, 16)])
        with self.assertRaises(ValueError):
            rel(self._data())

    def test_truncated_rela_refuses(self):
        _, rel = load([sec('.rela.dyn', 4, 0, 40, 24)])
        with self.assertRaises(ValueError):
            rel(self._data())


if __name__ == '__main__':
    unittest.main()
