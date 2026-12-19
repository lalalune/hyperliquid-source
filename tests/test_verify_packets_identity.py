import contextlib
import hashlib
import io
import os
from pathlib import Path
import sys
import tempfile
import unicodedata
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import verify_packets


def sha(data):
    return hashlib.sha256(data).hexdigest()


class VerifyPacketsIdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / 'repo'
        self.packet = self.root / 'research/work-items/pkt'
        self.packet.mkdir(parents=True)
        (self.packet / 'a.txt').write_bytes(b'a')
        (self.packet / 'sub').mkdir()
        (self.packet / 'sub/b.txt').write_bytes(b'b')

    def verify(self, rows):
        if isinstance(rows, bytes):
            (self.packet / 'MANIFEST.sha256').write_bytes(rows)
        else:
            (self.packet / 'MANIFEST.sha256').write_text(rows)
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            verify_packets.verify(self.root)
        return buffer.getvalue()

    def row(self, relative, body=b'a'):
        return f'{sha(body)}  {relative}\n'

    # Positive controls: every spelling packets actually use stays readable.
    def test_accepted_spellings_pass_alone(self):
        for relative, body in [('a.txt', b'a'), ('./a.txt', b'a'),
                               ('sub/../a.txt', b'a'), ('sub//b.txt', b'b'),
                               ('sub/./b.txt', b'b'), ('../pkt/a.txt', b'a'),
                               ('research/work-items/pkt/a.txt', b'a')]:
            with self.subTest(relative=relative):
                self.assertIn('1 entries', self.verify(self.row(relative, body)))

    def test_comments_blanks_and_dangling_row_still_grandfathered(self):
        out = self.verify('# packet\n\n' + self.row('a.txt')
                          + self.row('gone.txt', b'never committed'))
        self.assertIn('1 grandfathered', out)

    def test_distinct_files_with_same_bytes_pass(self):
        (self.packet / 'copy.txt').write_bytes(b'a')
        self.assertIn('2 entries', self.verify(self.row('a.txt') + self.row('copy.txt')))

    def test_case_differing_distinct_files_pass(self):
        try:
            (self.packet / 'A.txt').write_bytes(b'A')
        except OSError:
            self.skipTest('case-insensitive filesystem')
        if (self.packet / 'A.txt').samefile(self.packet / 'a.txt'):
            self.skipTest('case-insensitive filesystem')
        out = self.verify(self.row('a.txt') + self.row('A.txt', b'A'))
        self.assertIn('2 entries', out)

    def test_space_inside_name_passes(self):
        (self.packet / 'a b.txt').write_bytes(b'a')
        self.assertIn('1 entries', self.verify(self.row('a b.txt')))

    # One file, two spellings: duplicate identity, however it is spelled.
    def test_lexical_alias_duplicates_rejected(self):
        for alias in ['./a.txt', 'sub/../a.txt', 'a.txt/', '././a.txt']:
            with self.subTest(alias=alias):
                with self.assertRaisesRegex(ValueError, 'Duplicate manifest entry'):
                    self.verify(self.row('a.txt') + self.row(alias))
        with self.assertRaisesRegex(ValueError, 'Duplicate manifest entry'):
            self.verify(self.row('sub/b.txt', b'b') + self.row('sub//b.txt', b'b'))

    def test_dangling_alias_duplicate_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate manifest entry'):
            self.verify(self.row('gone.txt', b'x') + self.row('./gone.txt', b'x'))

    def test_nfc_nfd_duplicate_rejected(self):
        nfc = unicodedata.normalize('NFC', 'café.txt')
        nfd = unicodedata.normalize('NFD', 'café.txt')
        with self.assertRaisesRegex(ValueError, 'Duplicate manifest entry'):
            self.verify(self.row(nfc, b'x') + self.row(nfd, b'x'))

    def test_anchor_alias_duplicates_rejected(self):
        for alias in ['../pkt/a.txt', 'research/work-items/pkt/a.txt']:
            with self.subTest(alias=alias):
                with self.assertRaisesRegex(ValueError, 'Duplicate manifest entry'):
                    self.verify(self.row('a.txt') + self.row(alias))

    def test_symlink_and_hardlink_alias_duplicates_rejected(self):
        try:
            os.symlink('a.txt', self.packet / 'link.txt')
            os.link(self.packet / 'a.txt', self.packet / 'hard.txt')
        except OSError:
            self.skipTest('links unavailable')
        for alias in ['link.txt', 'hard.txt']:
            with self.subTest(alias=alias):
                with self.assertRaisesRegex(ValueError, 'Duplicate manifest entry'):
                    self.verify(self.row('a.txt') + self.row(alias))

    # Spellings that alias only elsewhere must not fall into the
    # grandfathered bucket on this host.
    def test_cross_platform_alias_spellings_rejected(self):
        for relative in ['sub\\b.txt', 'a.txt:stream', 'C:/a.txt', 'a.txt.',
                         'sub /b.txt']:
            with self.subTest(relative=relative):
                with self.assertRaisesRegex(ValueError, 'Invalid manifest entry path'):
                    self.verify(self.row('a.txt') + self.row(relative, b'x'))

    def test_absolute_and_control_rows_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Invalid manifest entry path'):
            self.verify(self.row(str(self.packet / 'a.txt')))
        for relative in ['a\tb.txt', 'a\x00b.txt', 'a\x7fb.txt']:
            with self.subTest(relative=repr(relative)):
                with self.assertRaisesRegex(ValueError, 'Invalid manifest entry path'):
                    self.verify(self.row('a.txt') + self.row(relative, b'x'))

    def test_whitespace_padded_entry_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Malformed manifest entry'):
            self.verify('  ' + self.row('a.txt'))
        with self.assertRaisesRegex(ValueError, 'Invalid manifest entry path'):
            self.verify(self.row('a.txt  '))

    def test_invalid_utf8_manifest_rejected_not_grandfathered(self):
        rows = self.row('a.txt').encode() + sha(b'z').encode() + b'  caf\xff.txt\n'
        with self.assertRaisesRegex(ValueError, 'not valid UTF-8'):
            self.verify(rows)


if __name__ == '__main__':
    unittest.main()
