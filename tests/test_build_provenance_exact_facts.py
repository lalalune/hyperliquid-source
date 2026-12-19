"""Exact-fact shapes in build_provenance: one validated reader for the
header, .comment, .interp, program-header, .dynamic and GNU-note facts
derive() labels exact. Ambiguous or malformed shapes are refused (or,
for stray dynstr strings, ignored) instead of being recorded as facts;
canonical captures derive byte-identical facts."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import build_provenance
from build_provenance import derive


def sectioned_elf(pairs):
    distinct = [b'.shstrtab']
    for name, *_rest in pairs:
        if name not in distinct:
            distinct.append(name)
    names = b'\x00' + b''.join(n + b'\x00' for n in distinct)
    body = bytearray(64)
    body[:6] = b'\x7fELF\x02\x01'
    struct.pack_into('<HH', body, 16, 3, 0x3E)
    entries = [(b'.shstrtab', 3, names, 0, 0)] + list(pairs)
    rows = [bytes(64)]
    for name, kind, blob, link, entsize in entries:
        rows.append(struct.pack('<IIQQQQIIQQ', names.index(name + b'\x00'),
                                kind, 0, 0, len(body), len(blob), link, 0, 8,
                                entsize))
        body += blob
    struct.pack_into('<Q', body, 40, len(body))
    struct.pack_into('<HHH', body, 58, 64, len(rows), 1)
    body += b''.join(rows)
    return bytes(body)


def dynamic_elf(tags, dynstr=b'\0libfixture.so\0', dyn_kind=6, str_kind=3,
                link=2, entsize=16):
    blob = b''.join(struct.pack('<qQ', *tag) for tag in tags)
    return sectioned_elf([(b'.dynstr', str_kind, dynstr, 0, 0),
                          (b'.dynamic', dyn_kind, blob, link, entsize)])


def with_phdrs(phdrs, phnum=None):
    data = bytearray(sectioned_elf([(b'.comment', 1, b'stamp\0', 0, 0)]))
    phoff = len(data)
    for row in phdrs:
        data += struct.pack('<IIQQQQQQ', *row)
    struct.pack_into('<Q', data, 32, phoff)
    struct.pack_into('<HH', data, 54, 56,
                     len(phdrs) if phnum is None else phnum)
    return bytes(data)


def note_elf(align, desc, kind=5, name=b'GNU\0', namesz=None):
    blob = struct.pack('<III', len(name) if namesz is None else namesz,
                       len(desc), kind) + name
    blob += b'\0' * (-len(blob) % 8) + desc
    blob += b'\0' * (-len(blob) % 8)
    data = bytearray(sectioned_elf([(b'.note.gnu.property', 7, blob, 0, 0)]))
    shoff = struct.unpack_from('<Q', data, 40)[0]
    struct.pack_into('<Q', data, shoff + 2 * 64 + 48, align)
    return bytes(data)


def facts(data):
    return {i['key']: i['value'] for i in derive(data)}


class HeaderIdentityTests(unittest.TestCase):
    def test_canonical_header_is_exact(self):
        got = facts(sectioned_elf([(b'.comment', 1, b'stamp\0', 0, 0)]))
        self.assertEqual((got['elf.type'], got['elf.machine']),
                         ('DYN', 'x86-64'))

    def test_unknown_type_or_machine_is_refused_not_exact_none(self):
        base = sectioned_elf([(b'.comment', 1, b'stamp\0', 0, 0)])
        for offset, value in ((16, 1), (16, 4), (18, 183), (18, 0)):
            data = bytearray(base)
            struct.pack_into('<H', data, offset, value)
            with self.assertRaisesRegex(ValueError, 'Unsupported ELF'):
                derive(bytes(data))


class CommentInterpTests(unittest.TestCase):
    def test_canonical_comment_and_interp(self):
        got = facts(sectioned_elf([
            (b'.comment', 1, b'GCC: (GNU) 13.3.0\0rustc version 1.95.0\0', 0, 0),
            (b'.interp', 1, b'/lib64/ld-linux-x86-64.so.2\0', 0, 0)]))
        self.assertEqual(got['interp'], '/lib64/ld-linux-x86-64.so.2')
        comments = [i['value'] for i in derive(sectioned_elf(
            [(b'.comment', 1, b'a\0b\0', 0, 0)])) if i['key'] == 'comment']
        self.assertEqual(comments, ['a', 'b'])

    def test_malformed_interp_shapes_refused(self):
        for blob in (b'', b'\0', b'relative/ld.so\0', b'/lib/ld.so',
                     b'/lib/ld.so\0\0', b'/lib/\0ld.so\0',
                     b'/lib/ld\x01.so\0'):
            with self.assertRaisesRegex(ValueError, 'interp'):
                derive(sectioned_elf([(b'.interp', 1, blob, 0, 0)]))

    def test_malformed_comment_shapes_refused(self):
        for blob in (b'unterminated', b'a\x01b\0', b'a\x7fb\0'):
            with self.assertRaisesRegex(ValueError, 'comment'):
                derive(sectioned_elf([(b'.comment', 1, blob, 0, 0)]))


class SegmentTests(unittest.TestCase):
    def test_canonical_segments(self):
        got = facts(with_phdrs([(0x6474E552, 4, 64, 0, 0, 8, 8, 0),
                                (0x6474E551, 6, 0, 0, 0, 0, 0, 0)]))
        self.assertEqual(got['segment.GNU_RELRO'], 'R')
        self.assertEqual(got['segment.GNU_STACK'], 'RW')

    def test_duplicate_unknown_flags_and_outside_file_refused(self):
        for phdrs in ([(0x6474E551, 6, 0, 0, 0, 0, 0, 0)] * 2,
                      [(0x6474E551, 8, 0, 0, 0, 0, 0, 0)],
                      [(0x6474E552, 4, 10 ** 9, 0, 0, 10 ** 9, 10 ** 9, 0)],
                      [(0x6474E552, 4, 64, 0, 0, 16, 8, 0)]):
            with self.assertRaisesRegex(ValueError, 'segment'):
                derive(with_phdrs(phdrs))

    def test_pn_xnum_count_comes_from_section_header_zero(self):
        data = bytearray(with_phdrs([(0x6474E551, 6, 0, 0, 0, 0, 0, 0)],
                                    phnum=0xFFFF))
        shoff = struct.unpack_from('<Q', data, 40)[0]
        struct.pack_into('<I', data, shoff + 44, 1)  # sh_info of section 0
        self.assertEqual(facts(bytes(data))['segment.GNU_STACK'], 'RW')


class DynamicTests(unittest.TestCase):
    def test_canonical_dynamic(self):
        got = facts(dynamic_elf([(1, 1), (30, 8), (0x6FFFFFFB, 0x08000000),
                                 (0, 0)]))
        self.assertEqual(got['dynamic.needed'], ['libfixture.so'])
        self.assertIs(got['dynamic.bind_now'], True)
        self.assertIs(got['dynamic.pie_flag'], True)

    def test_wrong_section_type_link_or_entsize_refused(self):
        for kwargs in ({'dyn_kind': 1}, {'str_kind': 1}, {'link': 1},
                       {'entsize': 8}):
            with self.assertRaisesRegex(ValueError, 'dynamic|dynstr'):
                derive(dynamic_elf([(1, 1), (0, 0)], **kwargs))

    def test_duplicate_singletons_and_needed_refused(self):
        for tags in ([(30, 0), (30, 8), (0, 0)],
                     [(0x6FFFFFFB, 0), (0x6FFFFFFB, 1), (0, 0)],
                     [(24, 0), (24, 0), (0, 0)],
                     [(1, 1), (1, 1), (0, 0)],
                     [(15, 1), (29, 1), (0, 0)]):
            with self.assertRaisesRegex(ValueError, 'Duplicate|Both'):
                derive(dynamic_elf(tags))

    def test_empty_needed_string_refused(self):
        with self.assertRaisesRegex(ValueError, 'empty'):
            derive(dynamic_elf([(1, 0), (0, 0)]))

    def test_only_canonical_symbol_versions_count(self):
        dynstr = (b'\0GLIBC_2.39\0GLIBC_2..40\0GLIBC_02.041\0'
                  b'GLIBC_2.41.\0OPENSSL_3.0.0\0')
        got = facts(dynamic_elf([(0, 0)], dynstr=dynstr))
        self.assertEqual(got['dynamic.max_symbol_versions'],
                         {'GLIBC': '2.39', 'OPENSSL': '3.0.0'})


class GnuPropertyNoteTests(unittest.TestCase):
    def test_canonical_property_note(self):
        desc = struct.pack('<II', 2, 4) + b'\x01\0\0\0' + b'\0' * 4
        self.assertIs(facts(note_elf(8, desc))['elf.has_gnu_property_note'],
                      True)

    def test_empty_ragged_or_misaligned_note_refused(self):
        with self.assertRaisesRegex(ValueError, 'empty descriptor'):
            derive(note_elf(8, b''))
        with self.assertRaisesRegex(ValueError, 'outside descriptor'):
            derive(note_elf(8, struct.pack('<II', 2, 100) + b'x' * 8))
        with self.assertRaisesRegex(ValueError, 'alignment'):
            derive(note_elf(3, struct.pack('<II', 2, 4) + b'\x01\0\0\0'))


class CliShapeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.saved = (build_provenance.ROOT, build_provenance.OUT,
                      build_provenance.record, sys.argv)
        build_provenance.ROOT = Path(self.temp.name)
        build_provenance.OUT = Path(self.temp.name) / 'out'
        self.calls = []
        build_provenance.record = lambda release: (
            self.calls.append(release) or {'target': 'x', 'facts': []})

    def tearDown(self):
        (build_provenance.ROOT, build_provenance.OUT,
         build_provenance.record, sys.argv) = self.saved

    def run_main(self, *argv):
        sys.argv = ['build_provenance.py', *argv]
        build_provenance.main()

    def test_unknown_release_is_a_clean_cli_error(self):
        with self.assertRaises(SystemExit):
            self.run_main('999')

    def test_check_and_diff_are_mutually_exclusive(self):
        with self.assertRaises(SystemExit):
            self.run_main('--check', '--diff', '115', 'visor')

    def test_duplicate_release_records_once(self):
        self.run_main('115', '115')
        self.assertEqual(self.calls, ['115'])
        written = Path(self.temp.name) / 'out/provenance-115.json'
        self.assertEqual(json.loads(written.read_text()),
                         {'target': 'x', 'facts': []})


if __name__ == '__main__':
    unittest.main()
