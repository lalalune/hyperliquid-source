import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import rea


@unittest.skipIf(os.name == 'nt', 'bare-name PATH probe uses a POSIX stub')
class ReaNodeBareNameTests(unittest.TestCase):
    def test_bare_rea_node_name_resolves_through_path(self):
        # REA_NODE may name the executable the way a shell would: a bare
        # name found on PATH. The version probe already runs it through
        # PATH, so find_node must return that PATH file, not a same-named
        # path under the current directory (which need not exist, and
        # beside which the npm shim would then be sought).
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / 'rea-node-stub'
            stub.write_text('#!/bin/sh\necho v24.22.1\n')
            stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
            env = {'REA_NODE': 'rea-node-stub',
                   'PATH': tmp + os.pathsep + os.environ.get('PATH', '')}
            with mock.patch.dict(os.environ, env):
                self.assertEqual(rea.find_node(), stub.resolve())


if __name__ == '__main__':
    unittest.main()
