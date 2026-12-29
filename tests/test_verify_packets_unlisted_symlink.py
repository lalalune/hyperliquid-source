import contextlib
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import verify_packets


def sha(data):
    return hashlib.sha256(data).hexdigest()


class UnlistedSymlinkTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / 'repo'
        self.packet = self.root / 'research/work-items/pkt'
        self.packet.mkdir(parents=True)
        (self.packet / 'a.txt').write_bytes(b'a')
        try:
            os.symlink('a.txt', self.packet / 'link.txt')
        except OSError:
            self.skipTest('symlinks unavailable')
        subprocess.run(['git', '-C', str(self.root), 'init', '-q'],
                       check=True, capture_output=True)

    def verify(self, rows):
        (self.packet / 'MANIFEST.sha256').write_text(rows)
        subprocess.run(['git', '-C', str(self.root), 'add', '-A'],
                       check=True, capture_output=True)
        with contextlib.redirect_stdout(io.StringIO()):
            verify_packets.verify(self.root)

    def test_unlisted_symlink_alias_is_refused(self):
        # The manifest lists a.txt only. Resolving the committed
        # symlink credited link.txt with a.txt's row, so the link
        # itself was pinned by no manifest and retargeting it to
        # another pinned file would have stayed green.
        with self.assertRaisesRegex(
                ValueError, 'No manifest lists the committed file .*link.txt'):
            self.verify(f'{sha(b"a")}  a.txt\n')

    def test_symlink_listed_by_its_own_name_passes(self):
        self.verify(f'{sha(b"a")}  link.txt\n')


if __name__ == '__main__':
    unittest.main()
