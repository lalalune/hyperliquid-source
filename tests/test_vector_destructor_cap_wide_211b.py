import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('vector_destructor_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.destroy_vector({'begin_present':True,'elements':[],'capacity_bytes':1<<64})
  with self.assertRaises(ValueError): m.StringField('heap',(1<<64)+5).delete_size()
 def test_ok(self):
  self.assertEqual(m.destroy_vector({'begin_present':True,'elements':[],'capacity_bytes':0x3f0}),[('delete-storage',0x3f0)])
  self.assertEqual(m.StringField('heap',5).delete_size(),6)
if __name__=='__main__': unittest.main()
