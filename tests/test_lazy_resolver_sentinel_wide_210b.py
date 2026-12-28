import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('lazy_resolver_115')
def chain():
 def slot(node_id,out): out['value']=5
 return {1:{'slot24':slot,'next':None}}
class T(unittest.TestCase):
 def test_bad(self):
  owner={'cb8':(1<<65)-1,'c70':1,'c18':0,'c60':0,'c30':0}; inv=[]
  with self.assertRaises(ValueError): m.resolve(owner,chain(),inv)
  self.assertEqual(inv,[])
 def test_ok(self):
  owner=m.fresh_owner(1); inv=[]
  self.assertEqual(m.resolve(owner,chain(),inv),(True,[]))
  self.assertEqual(owner['cb8'],5)
if __name__=='__main__': unittest.main()
