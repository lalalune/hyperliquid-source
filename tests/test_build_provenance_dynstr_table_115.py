"""Malformed .dynstr tables in build_provenance (#115).

The hardening-import and symbol-version facts are exact facts read by
scanning every .dynstr string. A string table starts with a NUL byte
(offset 0 is the empty string) and every string in it is
NUL-terminated, so an unterminated tail string is truncated data, not
an import or a symbol version the binary carries.
"""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

from build_provenance import derive


def dynamic_elf(dynstr):
    names = b'\0.shstrtab\0.dynstr\0.dynamic\0'
    blob = struct.pack('<qQ', 0, 0)  # DT_NULL only
    body = bytearray(64)
    body[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<HH', body, 16, 3, 0x3E)
    rows = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    for name, kind, data, link, entsize in (
            (b'.shstrtab', 3, names, 0, 0), (b'.dynstr', 3, dynstr, 0, 0),
            (b'.dynamic', 6, blob, 2, 16)):
        body += b'\0' * (-len(body) % 8)
        rows.append((names.index(name + b'\0'), kind, 0, 0, len(body),
                     len(data), link, 0, 8, entsize))
        body += data
    body += b'\0' * (-len(body) % 8)
    struct.pack_into('<Q', body, 40, len(body))
    struct.pack_into('<HHH', body, 58, 64, len(rows), 1)
    for row in rows:
        body += struct.pack('<IIQQQQIIQQ', *row)
    return bytes(body)


def facts(dynstr):
    return {i['key']: i['value'] for i in derive(dynamic_elf(dynstr))}


class DynstrTableTests(unittest.TestCase):
    def test_unterminated_tail_is_not_a_hardening_import(self):
        with self.assertRaisesRegex(ValueError, r'\.dynstr'):
            facts(b'\0__stack_chk_fail')

    def test_unterminated_tail_is_not_a_symbol_version(self):
        with self.assertRaisesRegex(ValueError, r'\.dynstr'):
            facts(b'\0GLIBC_2.39\0GLIBC_9.99')

    def test_table_must_start_with_the_empty_string(self):
        with self.assertRaisesRegex(ValueError, r'\.dynstr'):
            facts(b'__stack_chk_fail\0')

    def test_well_formed_table_still_scanned(self):
        got = facts(b'\0__stack_chk_fail\0GLIBC_2.39\0')
        self.assertEqual(got['dynamic.hardening_imports'],
                         ['__stack_chk_fail'])
        self.assertEqual(got['dynamic.max_symbol_versions'],
                         {'GLIBC': '2.39'})


if __name__ == '__main__':
    unittest.main()
