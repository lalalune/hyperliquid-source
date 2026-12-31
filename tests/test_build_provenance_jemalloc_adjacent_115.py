"""Adjacent jemalloc version strings in build_provenance (#115).

Two NUL-terminated version strings placed back to back share a single
NUL byte. The scan must report both exact facts; consuming the first
string's trailing NUL as part of its match hides the second string.
"""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

from build_provenance import derive

V1 = '5.3.0-0-g' + 'a' * 40
V2 = '5.2.1-3-g' + 'b' * 40


def elf_with(blob):
    names = b'\0.shstrtab\0.rodata\0'
    body = bytearray(64)
    body[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<HH', body, 16, 3, 0x3E)
    entries = [(b'.shstrtab', 3, names), (b'.rodata', 1, blob)]
    rows = [bytes(64)]
    for name, kind, data in entries:
        rows.append(struct.pack('<IIQQQQIIQQ', names.index(name + b'\0'),
                                kind, 0, 0, len(body), len(data), 0, 0, 8, 0))
        body += data
    struct.pack_into('<Q', body, 40, len(body))
    struct.pack_into('<HHH', body, 58, 64, len(rows), 1)
    body += b''.join(rows)
    return bytes(body)


def jemalloc_facts(blob):
    return [i['value'] for i in derive(elf_with(blob))
            if i['key'] == 'jemalloc.version_string']


class AdjacentJemallocTests(unittest.TestCase):
    def test_adjacent_strings_sharing_one_nul_are_both_reported(self):
        blob = ('\0' + V1 + '\0' + V2 + '\0').encode()
        self.assertEqual(sorted(jemalloc_facts(blob)), sorted([V1, V2]))

    def test_single_and_separated_strings_still_reported(self):
        self.assertEqual(jemalloc_facts(('\0' + V1 + '\0').encode()), [V1])
        blob = ('\0' + V1 + '\0x\0' + V2 + '\0').encode()
        self.assertEqual(sorted(jemalloc_facts(blob)), sorted([V1, V2]))

    def test_unterminated_string_is_not_a_fact(self):
        # derive() scans the whole file, and the synthetic ELF's section
        # headers (zero-filled) follow .rodata, so a blob ending in V1 is
        # in fact NUL-terminated by those header bytes. A trailing non-NUL
        # byte makes the string genuinely unterminated in the scanned data.
        self.assertEqual(jemalloc_facts(('\0' + V1 + '\x01').encode()), [])


if __name__ == '__main__':
    unittest.main()
