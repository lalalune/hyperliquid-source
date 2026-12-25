"""RE-006: alt-twap-checks texts() must stop mergeable strings at the first NUL."""
import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-alt-twap-checks-5a18b30'
SPEC = importlib.util.spec_from_file_location('twap_checks_verify_115', PACKET / 'verify.py')
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)

SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 1, 2, 4
SHF_MERGE, SHF_STRINGS = 0x10, 0x20


def section(flags, blob, entsize=1, offset=0):
    """One ELF64 section head: name, type, flags, addr, offset, size, link, info, align, entsize."""
    return (0, 1, flags, 0, offset, len(blob), 0, 0, 1, entsize)


def image(string_flags, blob, entsize=1, pointers=((0, 0), (0, 6))):
    """A two-slot pointer table into one string section, plus the matching heads/rows/content."""
    table = b'\0' * (8 * len(pointers))
    data = table + blob
    heads = [
        (0,) * 10,
        section(SHF_ALLOC, table, entsize=0, offset=0),
        section(string_flags, blob, entsize=entsize, offset=len(table)),
    ]
    rows = {1: [(8 * i, 1, ('', 3, 2, value, 0), addend) for i, (value, addend) in enumerate(pointers)]}
    content = lambda head: data[head[4]:head[4] + head[5]]  # noqa: E731
    return heads, content, rows


class TwapChecksTextsMergeable(unittest.TestCase):
    def test_mergeable_strings_stop_at_the_first_nul(self):
        blob = b'alpha\0beta\0gamma\0'
        heads, content, rows = image(SHF_ALLOC | SHF_MERGE | SHF_STRINGS, blob)
        self.assertEqual(V.texts(heads, content, rows, 1, 0),
                         'texts:%s %s' % (b'alpha'.hex(), b'beta'.hex()))
        # constant() already ends a 0x30 read at the terminator; texts() names the payload only.
        self.assertEqual(V.constant(heads, content, {}, 2, 0), 'const:' + b'alpha\0'.hex())
        self.assertEqual(V.constant(heads, content, {}, 2, 6), 'const:' + b'beta\0'.hex())

    def test_mergeable_strings_are_named_when_the_remainder_exceeds_64_bytes(self):
        blob = b'alpha\0' + b'x' * 70 + b'\0'
        heads, content, rows = image(SHF_ALLOC | SHF_MERGE | SHF_STRINGS, blob, pointers=((0, 0), (0, 0)))
        self.assertEqual(V.texts(heads, content, rows, 1, 0),
                         'texts:%s %s' % (b'alpha'.hex(), b'alpha'.hex()))

    def test_mergeable_fixed_size_entries_still_truncate_to_entsize(self):
        blob = b'ABCDEFGHIJKLMNOP'
        heads, content, rows = image(SHF_ALLOC | SHF_MERGE, blob, entsize=4, pointers=((0, 0), (0, 4)))
        self.assertEqual(V.texts(heads, content, rows, 1, 0),
                         'texts:%s %s' % (b'ABCD'.hex(), b'EFGH'.hex()))

    def test_plain_sections_still_run_to_the_section_end(self):
        blob = b'alpha\0beta'
        heads, content, rows = image(SHF_ALLOC, blob, pointers=((0, 0), (0, 6)))
        self.assertEqual(V.texts(heads, content, rows, 1, 0),
                         'texts:%s %s' % (blob.hex(), b'beta'.hex()))

    def test_plain_section_remainder_over_64_bytes_is_still_refused(self):
        blob = b'a' * 65
        heads, content, rows = image(SHF_ALLOC, blob, pointers=((0, 0), (0, 0)))
        self.assertEqual(V.texts(heads, content, rows, 1, 0), '')

    def test_unterminated_mergeable_string_is_refused(self):
        blob = b'alpha'
        heads, content, rows = image(SHF_ALLOC | SHF_MERGE | SHF_STRINGS, blob, pointers=((0, 0), (0, 0)))
        self.assertEqual(V.texts(heads, content, rows, 1, 0), '')

    def test_writable_or_executable_text_section_is_refused(self):
        blob = b'alpha\0beta\0'
        for flags in (SHF_ALLOC | SHF_WRITE | SHF_MERGE | SHF_STRINGS,
                      SHF_ALLOC | SHF_EXECINSTR | SHF_MERGE | SHF_STRINGS):
            heads, content, rows = image(flags, blob)
            self.assertEqual(V.texts(heads, content, rows, 1, 0), '')


if __name__ == '__main__':
    unittest.main()
