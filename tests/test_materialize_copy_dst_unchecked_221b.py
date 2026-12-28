import sys,unittest
from pathlib import Path
import importlib,importlib.util,os
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('lazy_materialize_predicate_115')
class T(unittest.TestCase):
 def test_bad(self):
  elt={'flag':0,'p78':0,'p08':0}  # copy dst fields absent
  oracle=lambda o,e:(0,{'f58':1,'f68':2,'f48':3,'f40':4,'f78':5})
  with self.assertRaises(ValueError):m.lazy_materialize_predicate({},elt,oracle)
  self.assertEqual(elt,{'flag':0,'p78':0,'p08':0})
 def test_ok(self):
  elt={'flag':0,'p78':0,'p08':0,'f80':0,'f88':0,'f90':0,'f98':0,'fa0':0}
  oracle=lambda o,e:(0,{'f58':1,'f68':2,'f48':3,'f40':4,'f78':5})
  self.assertEqual(m.lazy_materialize_predicate({},elt,oracle),1)
  self.assertEqual((elt['flag'],elt['f80'],elt['fa0']),(1,1,5))
