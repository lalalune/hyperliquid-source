import contextlib


import hashlib


import io


from pathlib import Path


import subprocess


import sys


import tempfile


import unittest


from unittest import mock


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

    def test_deleted_committed_payload_rejected(self):
        # A committed payload that is later deleted must not pass as a
        # grandfathered historical row: git history tells the vanish
        # apart from a payload that was never committed.
        room = self.packet()
        self.manifest(room, self.entry(room, 'payload.bin', b'evidence'))
        git = lambda *args: subprocess.run(
            ['git', '-C', str(self.root), *args],
            check=True, capture_output=True)
        git('init', '-q')
        git('config', 'user.email', 'test@example.invalid')
        git('config', 'user.name', 'test')
        git('add', '-A')
        git('commit', '-qm', 'packet')
        (room / 'payload.bin').unlink()
        git('add', '-A')
        git('commit', '-qm', 'delete payload')
        with self.assertRaisesRegex(ValueError, 'vanished'):
            self.run_all()

    def test_never_committed_row_stays_grandfathered_in_git(self):
        room = self.packet()
        self.manifest(room, self.entry(room, 'kept.txt', b'ok')
                      + f'{sha(b"never committed")}  gone.txt\n')
        git = lambda *args: subprocess.run(
            ['git', '-C', str(self.root), *args],
            check=True, capture_output=True)
        git('init', '-q')
        git('config', 'user.email', 'test@example.invalid')
        git('config', 'user.name', 'test')
        git('add', '-A')
        git('commit', '-qm', 'packet')
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            verify_packets.verify(self.root)
        self.assertIn('1 grandfathered', buffer.getvalue())

    def git(self, *args):
        return subprocess.run(
            ['git', '-C', str(self.root), *args],
            check=True, capture_output=True, text=True)

    def init_git(self):
        self.git('init', '-q')
        self.git('config', 'user.email', 'test@example.invalid')
        self.git('config', 'user.name', 'test')

    def test_side_branch_only_payload_stays_grandfathered(self):
        # The probe reads HEAD's history only: a payload committed
        # solely on a side branch was never part of this packet's
        # history, so its row stays grandfathered on this line.
        room = self.packet()
        self.manifest(room, self.entry(room, 'kept.txt', b'ok')
                      + f'{sha(b"side branch only")}  gone.txt\n')
        self.init_git()
        self.git('add', '-A')
        self.git('commit', '-qm', 'packet')
        main = self.git('rev-parse', '--abbrev-ref', 'HEAD').stdout.strip()
        self.git('checkout', '-qb', 'side')
        (room / 'gone.txt').write_bytes(b'side branch only')
        self.git('add', '-A')
        self.git('commit', '-qm', 'side payload')
        self.git('checkout', '-q', main)
        self.assertFalse((room / 'gone.txt').exists())
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            verify_packets.verify(self.root)
        self.assertIn('1 grandfathered', buffer.getvalue())

    def test_probe_failure_surfaces_as_verify_error(self):
        # Inside a checkout a broken probe must fail closed: only
        # "not a git work tree" grandfathers a dangling row.
        room = self.packet()
        self.manifest(room, self.entry(room, 'kept.txt', b'ok')
                      + f'{sha(b"never committed")}  gone.txt\n')
        with mock.patch.object(
                verify_packets.subprocess, 'run',
                side_effect=OSError('git missing')):
            with self.assertRaisesRegex(ValueError, 'history probe failed'):
                self.run_all()

    def test_nonzero_probe_surfaces_as_verify_error(self):
        room = self.packet()
        self.manifest(room, self.entry(room, 'kept.txt', b'ok')
                      + f'{sha(b"never committed")}  gone.txt\n')

        def fake_run(args, **kwargs):
            if 'rev-parse' in args:
                return subprocess.CompletedProcess(args, 0, 'true\n', '')
            return subprocess.CompletedProcess(
                args, 128, '', 'fatal: corrupt repository')

        with mock.patch.object(verify_packets.subprocess, 'run', fake_run):
            with self.assertRaisesRegex(ValueError, 'history probe failed'):
                self.run_all()

    def test_transient_probe_failure_keeps_trying_candidates(self):
        # A transient failure on the first candidate join must not
        # abandon the remaining joins: a later candidate still proves
        # the vanish.
        room = self.packet()
        self.manifest(room, self.entry(room, 'kept.txt', b'ok')
                      + f'{sha(b"evidence")}  gone.txt\n')
        log_calls = []

        def fake_run(args, **kwargs):
            if 'rev-parse' in args:
                return subprocess.CompletedProcess(args, 0, 'true\n', '')
            log_calls.append(args)
            if len(log_calls) == 1:
                return subprocess.CompletedProcess(
                    args, 128, '', 'fatal: transient failure')
            return subprocess.CompletedProcess(args, 0, 'abc123\n', '')

        with mock.patch.object(verify_packets.subprocess, 'run', fake_run):
            with self.assertRaisesRegex(ValueError, 'vanished'):
                self.run_all()
        self.assertGreaterEqual(len(log_calls), 2)

    def test_symlinked_ancestor_payload_vanish_detected(self):
        # resolved() follows symlinks, so the probe must also check
        # the resolved spelling: the payload is tracked under its
        # real path, not through the symlinked ancestor.
        real = self.root / 'research/work-items/real-pkt'
        real.mkdir(parents=True)
        (real / 'payload.bin').write_bytes(b'evidence')
        link = self.root / 'research/work-items/link-pkt'
        try:
            link.symlink_to(real, target_is_directory=True)
        except OSError:
            self.skipTest('symlinks unavailable')
        self.init_git()
        self.git('add', '-A')
        self.git('commit', '-qm', 'packet')
        (real / 'payload.bin').unlink()
        self.git('add', '-A')
        self.git('commit', '-qm', 'delete payload')
        self.assertTrue(
            verify_packets.ever_tracked(self.root, link, 'payload.bin'))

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


class RepositoryPacketCoverageTests(unittest.TestCase):
    def test_every_committed_manifest_passes(self):
        verify_packets.verify(Path(__file__).resolve().parents[1])


if __name__ == '__main__':
    unittest.main()
