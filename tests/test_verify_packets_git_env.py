"""unlisted_files must read the checkout at `root`, not a foreign GIT_DIR."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import verify_packets  # noqa: E402


def _git(cwd, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    subprocess.run(['git', '-C', str(cwd), *args], check=True,
                   capture_output=True, env=env)


class UnlistedFilesGitEnvTests(unittest.TestCase):
    def test_inherited_git_dir_cannot_hide_unlisted_packet_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, foreign = Path(tmp) / 'root', Path(tmp) / 'foreign'
            extra = root / 'research/work-items/pkt/extra.txt'
            extra.parent.mkdir(parents=True)
            extra.write_text('unlisted\n')
            foreign.mkdir()
            for repo in (root, foreign):
                _git(repo, 'init', '-q')
            _git(root, 'add', 'research/work-items/pkt/extra.txt')
            hostile = {'GIT_DIR': str(foreign / '.git'),
                       'GIT_WORK_TREE': str(foreign)}
            with mock.patch.dict(os.environ, hostile):
                found = verify_packets.unlisted_files(root, {'pkt'}, set())
            self.assertEqual(found, [extra])


if __name__ == '__main__':
    unittest.main()
