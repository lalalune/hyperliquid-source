import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import rea


class BareNameExplicitNodeTests(unittest.TestCase):
    def make_stub(self, directory):
        stub = Path(directory) / ('node.cmd' if os.name == 'nt' else 'node')
        stub.write_text('@echo off\necho v24.22.1\n' if os.name == 'nt'
                        else '#!/bin/sh\necho v24.22.1\n')
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        return stub

    def test_bare_name_resolves_through_path_not_cwd(self):
        # The version probe runs a bare REA_NODE through PATH lookup, so the
        # selected runtime must be that PATH executable. Returning
        # Path('node').resolve() instead names $CWD/node, which usually does
        # not exist, and every rea command then execs a missing file.
        with tempfile.TemporaryDirectory() as tmp:
            bindir = Path(tmp) / 'bin'
            elsewhere = Path(tmp) / 'elsewhere'
            bindir.mkdir()
            elsewhere.mkdir()
            stub = self.make_stub(bindir)
            env = {'REA_NODE': 'node', 'PATH': str(bindir)}
            with mock.patch.dict(os.environ, env):
                cwd = os.getcwd()
                os.chdir(elsewhere)
                try:
                    selected = rea.find_node()
                finally:
                    os.chdir(cwd)
            self.assertEqual(selected, stub.resolve())
            self.assertTrue(selected.is_file())

    def test_bare_name_missing_from_path_still_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {'REA_NODE': 'node', 'PATH': tmp}
            with mock.patch.dict(os.environ, env):
                with self.assertRaisesRegex(ValueError, 'needs Node'):
                    rea.find_node()

    def test_absolute_explicit_node_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = self.make_stub(tmp)
            with mock.patch.dict(os.environ, {'REA_NODE': str(stub)}):
                self.assertEqual(rea.find_node(), stub.resolve())


if __name__ == '__main__':
    unittest.main()
