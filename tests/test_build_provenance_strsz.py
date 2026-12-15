"""DT_STRSZ bounds the dynamic string table derive() may read.

The .dynstr section can be larger than the string table the dynamic
entries declare (DT_STRSZ). Strings past that bound are not part of the
dynamic string table, so a DT_NEEDED offset there -- or a hardening /
symbol-version name that only exists there -- must not become an exact
provenance fact.
"""
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from build_provenance import derive


def dynamic_elf(tags, dynstr):
    names = b'\0.shstrtab\0.dynstr\0.dynamic\0'
    blob = b''.join(struct.pack('<qQ', *tag) for tag in tags)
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


# Declared table is '\0libfixture.so\0' (15 bytes); the section carries
# extra names past it that no dynamic entry may reach.
DYNSTR = b'\0libfixture.so\0__stack_chk_fail\0GLIBC_2.39\0'
STRSZ = 15


def facts(tags, dynstr=DYNSTR):
    return {i['key']: i['value'] for i in derive(dynamic_elf(tags, dynstr))}


class DtStrszTests(unittest.TestCase):
    def test_needed_inside_declared_table_is_exact(self):
        got = facts([(1, 1), (10, STRSZ), (0, 0)])
        self.assertEqual(got['dynamic.needed'], ['libfixture.so'])

    def test_needed_past_declared_table_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'outside .dynstr'):
            facts([(1, STRSZ), (10, STRSZ), (0, 0)])

    def test_names_past_declared_table_are_not_facts(self):
        got = facts([(1, 1), (10, STRSZ), (0, 0)])
        self.assertEqual(got['dynamic.hardening_imports'], [])
        self.assertEqual(got['dynamic.max_symbol_versions'], {})

    def test_strsz_larger_than_section_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'DT_STRSZ'):
            facts([(1, 1), (10, len(DYNSTR) + 1), (0, 0)])

    def test_duplicate_strsz_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'DT_STRSZ'):
            facts([(1, 1), (10, STRSZ), (10, STRSZ), (0, 0)])


if __name__ == '__main__':
    unittest.main()
