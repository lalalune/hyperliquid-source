import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import os
from unittest import mock
import verify_imports as v
class T(unittest.TestCase):
    def capture(self, env=None):
        seen={}
        def fake(cmd, **kw):
            seen['cmd']=cmd; seen['env']=kw['env']; return 'abc\n'
        with mock.patch.dict(os.environ, {'GIT_DIR':'/elsewhere/.git','GIT_WORK_TREE':'/elsewhere'}):
            with mock.patch.object(v.subprocess,'check_output',fake):
                self.assertEqual(v.git(Path('/repo'),'pinned','rev-parse','HEAD',env=env),'abc')
        return seen['env']
    def test_inherited_git_location_is_stripped(self):
        env=self.capture()
        self.assertNotIn('GIT_DIR',env); self.assertNotIn('GIT_WORK_TREE',env)
        self.assertEqual(env['GIT_OPTIONAL_LOCKS'],'0')
    def test_explicit_fresh_index_survives(self):
        env=self.capture(env={**os.environ,'GIT_DIR':'/elsewhere/.git','GIT_INDEX_FILE':'/tmp/fresh-index'})
        self.assertNotIn('GIT_DIR',env)
        self.assertEqual(env['GIT_INDEX_FILE'],'/tmp/fresh-index')
if __name__=='__main__': unittest.main()
