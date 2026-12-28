import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('rb_insert_hint_4e260_115')
def tree5():
 t=m.Tree(); t.root=m.Node(5); t.count=1; return t
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.get_insert_unique_pos(tree5(),261)
  t=tree5(); t.root.key=261
  with self.assertRaises(ValueError): m.get_insert_unique_pos(t,5)
 def test_ok(self):
  t=tree5(); self.assertEqual(m.get_insert_unique_pos(t,5),(t.root,None))
  self.assertEqual(m.get_insert_unique_pos(t,6),(None,t.root))
if __name__=='__main__': unittest.main()
