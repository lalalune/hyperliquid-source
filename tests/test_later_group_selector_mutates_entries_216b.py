import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m = load('later_group_predicate_115')
class T(unittest.TestCase):
    def test_bad(self):
        p = m.LaterGroupPredicate(4, [(0,0),(0,0),(0,8),(0,8)], 1, 0, None)
        def selector(idx):
            if idx == 2:
                p.entries[3] = (8, 8)
                return 0
            return 1
        p.selector = selector
        self.assertEqual(p.run(), 1)
    def test_ok(self):
        p = m.LaterGroupPredicate(4, [(0,0),(0,0),(0,8),(0,8)], 1, 0,
                                  lambda idx: 1 if idx == 3 else 0)
        self.assertEqual(p.run(), 1)
        q = m.LaterGroupPredicate(3, [(0,0),(0,0),(8,8)], 1, 0,
                                  lambda idx: 1)
        self.assertEqual(q.run(), 0)
