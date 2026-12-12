"""An unknown release name is a usage error, not a KeyError traceback.

``build_provenance.py 999`` (or ``--diff 115 999``) used to reach
``TARGETS[release]`` and crash with ``KeyError: '999'``. The release
arguments now declare ``choices``, so argparse refuses them with its
usage message and exit code 2 before any artifact is read.
"""
import contextlib
import io
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build_provenance as bp


class ReleaseChoicesTests(unittest.TestCase):
    def run_main(self, *argv):
        with mock.patch.object(sys, 'argv', ['build_provenance.py', *argv]):
            with contextlib.redirect_stderr(io.StringIO()):
                bp.main()

    def test_unknown_release_is_usage_error(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_main('999')
        self.assertEqual(caught.exception.code, 2)

    def test_unknown_diff_release_is_usage_error(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_main('--diff', '115', '999')
        self.assertEqual(caught.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
