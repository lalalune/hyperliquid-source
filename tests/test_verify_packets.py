import contextlib


import hashlib


import io


from pathlib import Path


import subprocess


import sys


import tempfile


import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))


import verify_packets


def sha(data):
    return hashlib.sha256(data).hexdigest()


class VerifyPacketsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name).resolve()
        self.root = base / 'repo'
        self.root.mkdir()
        (self.root / 'research/work-items').mkdir(parents=True)

    def packet(self, relative='pkt-94'):
        directory = self.root / 'research/work-items' / relative
        directory.mkdir(parents=True)
        return directory

    def manifest(self, directory, rows, name='MANIFEST.sha256'):
        (directory / name).write_text(rows)
        return directory / name

    def entry(self, directory, name, body=b'bytes', relative=None):
        (directory / name).write_bytes(body)
        return f'{sha(body)}  {relative or name}\n'

    def run_all(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return verify_packets.verify(self.root)

    def test_valid_packet_passes(self):
        room = self.packet()
        rows = self.entry(room, 'README.md', b'a') + self.entry(room, 'records.json', b'b')
        self.manifest(room, rows)
        self.run_all()

    def test_tampered_bytes_rejected(self):
        room = self.packet()
        rows = self.entry(room, 'README.md', b'a')
        self.manifest(room, rows)
        (room / 'README.md').write_bytes(b'tampered')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            self.run_all()

    def test_unresolvable_row_grandfathered(self):
        room = self.packet()
        self.manifest(room, self.entry(room, 'kept.txt', b'ok')
                      + f'{sha(b"never committed")}  gone.txt\n')
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            verify_packets.verify(self.root)
        self.assertIn('1 grandfathered', buffer.getvalue())

    def test_broken_symlink_entry_rejected(self):
        room = self.packet()
        try:
            (room / 'gone.txt').symlink_to('missing-target.txt')
        except OSError:
            self.skipTest('symlinks unavailable')
        self.manifest(room, self.entry(room, 'kept.txt', b'ok')
                      + f'{sha(b"payload")}  gone.txt\n')
        with self.assertRaisesRegex(ValueError, 'missing file'):
            self.run_all()

    def test_malformed_line_rejected(self):
        room = self.packet()
        self.manifest(room, self.entry(room, 'a.txt') + 'notadigest  a.txt\n')
        with self.assertRaisesRegex(ValueError, 'Malformed manifest entry'):
            self.run_all()

    def test_uppercase_digest_rejected(self):
        room = self.packet()
        body = next(bytes([n]) for n in range(256)
                    if any(c in hashlib.sha256(bytes([n])).hexdigest() for c in 'abcdef'))
        self.manifest(room, self.entry(room, 'a.txt', body).upper().replace('  A.TXT', '  a.txt'))
        with self.assertRaisesRegex(ValueError, 'Malformed manifest entry'):
            self.run_all()

    def test_duplicate_entry_rejected(self):
        room = self.packet()
        row = self.entry(room, 'a.txt')
        self.manifest(room, row + row)
        with self.assertRaisesRegex(ValueError, 'Duplicate manifest entry'):
            self.run_all()

    def test_unicode_line_separator_does_not_spell_an_entry(self):
        room = self.packet()
        row = self.entry(room, 'a.txt')
        # The entry sits after a U+2028 inside a comment line:
        # splitlines() attested it as a row; LF-only splitting
        # leaves a comment-only manifest, which is empty.
        self.manifest(room, '# note\u2028' + row)
        with self.assertRaisesRegex(ValueError, 'Empty packet manifest'):
            self.run_all()

    def test_form_feed_in_entry_path_rejected(self):
        room = self.packet()
        row = self.entry(room, 'a.txt')
        self.manifest(room, row.replace('a.txt', 'a\x0c.txt'))
        with self.assertRaisesRegex(ValueError, 'Invalid manifest entry'):
            self.run_all()

    def test_crlf_manifest_still_passes(self):
        room = self.packet()
        self.manifest(room, self.entry(room, 'a.txt').replace('\n', '\r\n'))
        self.run_all()

    def test_empty_manifest_rejected(self):
        room = self.packet()
        self.manifest(room, '# only a comment\n')
        with self.assertRaisesRegex(ValueError, 'Empty packet manifest'):
            self.run_all()

    def test_path_outside_repository_rejected(self):
        (self.root.parent / 'leak.txt').write_bytes(b'leak')
        room = self.packet()
        self.manifest(room, f'{sha(b"leak")}  ../../../leak.txt\n')
        with self.assertRaisesRegex(ValueError, 'outside the repository'):
            self.run_all()

    def test_dotdot_through_file_entry_still_checked(self):
        # 'a.txt/../a.txt' is the same entry as 'a.txt' for
        # entry_key(), but the raw join lexists nowhere (a.txt is
        # not a directory), so it was grandfathered unchecked.
        room = self.packet()
        (room / 'a.txt').write_bytes(b'tampered')
        self.manifest(room, f'{sha(b"good")}  a.txt/../a.txt\n')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            self.run_all()

    def test_dotdot_through_file_entry_with_good_digest_passes(self):
        room = self.packet()
        self.manifest(room, self.entry(room, 'a.txt', b'good',
                                       relative='a.txt/../a.txt'))
        self.run_all()

    def test_repository_relative_entry_resolves(self):
        room = self.packet()
        tools = self.root / 'tools'
        tools.mkdir()
        (tools / 'probe.py').write_bytes(b'probe')
        self.manifest(room, f'{sha(b"probe")}  tools/probe.py\n')
        self.run_all()

    def test_generator_and_review_spellings_are_both_checked(self):
        # MANIFEST.sha256 and manifest.sha256 denote one file on a
        # case-insensitive host, so exercise the two spellings in siblings.
        # Tamper only the lowercase-spelled packet's bytes.
        upper = self.packet('pkt-upper')
        self.manifest(upper, self.entry(upper, 'README.md', b'good'), name='MANIFEST.sha256')
        lower = self.packet('pkt-lower')
        (lower / 'README.md').write_bytes(b'tampered')
        self.manifest(lower, f'{sha(b"good")}  README.md\n', name='manifest.sha256')
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            self.run_all()

    def test_case_differing_packet_directories_are_both_checked(self):
        lower = self.packet('pkt-case')
        (lower / 'README.md').write_bytes(b'tampered')
        self.manifest(lower, f'{sha(b"good")}  README.md\n')
        upper = self.root / 'research/work-items' / 'PKT-CASE'
        try:
            upper.mkdir()
        except FileExistsError:
            self.skipTest('case-insensitive filesystem')
        if upper.samefile(lower):
            self.skipTest('case-insensitive filesystem')
        self.manifest(upper, self.entry(upper, 'README.md', b'good'))
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            self.run_all()

    def test_missing_packet_tree_rejected(self):
        (self.root / 'research/work-items').rmdir()
        with self.assertRaisesRegex(ValueError, 'Missing packet tree'):
            self.run_all()


class UnlistedFileTests(VerifyPacketsTests):
    """The rule for committed files needs a git checkout; the tests it inherits run in one too."""

    def setUp(self):
        super().setUp()
        self.git('init', '-q')

    def git(self, *words):
        subprocess.run(['git', '-C', str(self.root), *words], check=True, capture_output=True)

    def test_dropped_line_is_refused(self):
        room = self.packet()
        rows = [self.entry(room, 'README.md', b'a'), self.entry(room, 'records.json', b'b')]
        self.manifest(room, ''.join(rows))
        self.git('add', '-A')
        self.run_all()
        (room / 'scratch.txt').write_text('not committed')
        self.run_all()
        self.manifest(room, rows[0])
        with self.assertRaisesRegex(ValueError, 'No manifest lists the committed file .*pkt-94/records.json'):
            self.run_all()
        # A line of another packet's manifest pins the file as well.
        other = self.packet('pkt-other')
        self.manifest(other, f"{sha(b'b')}  ../pkt-94/records.json\n")
        self.run_all()

    def test_exceptions_are_by_packet(self):
        room, bare = self.packet(), self.packet('no-manifest')
        self.manifest(room, self.entry(room, 'README.md', b'a'))
        self.entry(room, 'extra.log')
        self.entry(bare, 'README.md')
        self.git('add', '-A')
        with self.assertRaisesRegex(ValueError, 'pkt-94/extra.log'):
            self.run_all()
        (self.root / verify_packets.UNLISTED).write_text('# comment\npkt-94\n')
        self.run_all()


class RepositoryPacketCoverageTests(unittest.TestCase):
    def test_every_committed_manifest_passes(self):
        verify_packets.verify(Path(__file__).resolve().parents[1])


if __name__ == '__main__':
    unittest.main()
