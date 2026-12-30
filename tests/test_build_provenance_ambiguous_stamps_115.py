import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

from build_provenance import derive, interpret


def elf(comment, rodata):
    names = b'\0.shstrtab\0.comment\0.rodata\0'
    body = bytearray(64)
    body[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<HH', body, 16, 3, 0x3E)
    blobs = [names, comment, rodata]
    offsets = []
    for blob in blobs:
        offsets.append(len(body))
        body += blob
    struct.pack_into('<Q', body, 40, len(body))
    struct.pack_into('<HHH', body, 58, 64, 4, 1)
    rows = [(0, 0, 0, 0, 0, 0)]
    for name, blob, off in zip((b'.shstrtab', b'.comment', b'.rodata'), blobs, offsets):
        rows.append((names.index(name + b'\0'), 3 if name == b'.shstrtab' else 1,
                     0, 0, off, len(blob)))
    for row in rows:
        body += struct.pack('<IIQQQQIIQQ', *row, 0, 0, 1, 0)
    return bytes(body)


def by_key(items, key):
    return [i for i in items if i['key'] == key]


class AmbiguousStampsTests(unittest.TestCase):
    def test_two_distinct_rustc_stamps_do_not_infer_linker(self):
        comment = (b'rustc version 1.90.0 (aaaa 2025-01-01)\0'
                   b'Linker: LLD 20 (/checkout/src/llvm-project/llvm)\0'
                   b'rustc version 1.80.0 (bbbb 2024-01-01)\0')
        facts = interpret(derive(elf(comment, b'')))
        self.assertEqual(by_key(facts, 'linker'), [])

    def test_single_rustc_stamp_still_infers_linker(self):
        comment = (b'rustc version 1.90.0 (aaaa 2025-01-01)\0'
                   b'Linker: LLD 20 (/checkout/src/llvm-project/llvm)\0')
        facts = interpret(derive(elf(comment, b'')))
        self.assertEqual(len(by_key(facts, 'linker')), 1)

    def test_two_distinct_jemalloc_versions_are_unknown_not_first(self):
        rodata = (b'\0' + b'5.3.0-0-g' + b'a' * 40 + b'\0\0'
                  + b'5.2.1-0-g' + b'b' * 40 + b'\0')
        facts = interpret(derive(elf(b'', rodata)))
        alloc = by_key(facts, 'global_allocator')
        self.assertEqual([(i['label'], i['value']) for i in alloc],
                         [('unknown', None)])

    def test_two_distinct_gcc_stamps_do_not_infer_build_host(self):
        items = [
            {'key': 'comment', 'label': 'exact',
             'value': 'GCC: (Ubuntu 13.3.0-6ubuntu2~24.04) 13.3.0', 'evidence': {}},
            {'key': 'comment', 'label': 'exact',
             'value': 'GCC: (Debian 12.2.0-14) 12.2.0', 'evidence': {}},
            {'key': 'dynamic.max_symbol_versions', 'label': 'exact',
             'value': {'GLIBC': '2.39'}, 'evidence': {}},
        ]
        self.assertEqual(by_key(interpret(items), 'build_host'), [])

    def test_single_jemalloc_version_still_inferred(self):
        rodata = b'\0' + b'5.3.0-0-g' + b'a' * 40 + b'\0'
        facts = interpret(derive(elf(b'', rodata)))
        alloc = by_key(facts, 'global_allocator')
        self.assertEqual(alloc[0]['label'], 'inferred')
        self.assertIn('5.3.0', alloc[0]['value'])


if __name__ == '__main__':
    unittest.main()
