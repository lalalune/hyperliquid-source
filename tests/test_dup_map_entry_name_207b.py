import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('map_serializer_7630_115')
class T(unittest.TestCase):
 def test_bad(self):
  e=lambda n,v:{'verification':0,'flags':0,'type':0,'name':n,'value':v,'serialize_error':0,'rec_d9_bit0':False,'rec_d9_bit7':False}
  with self.assertRaises(ValueError): m.serialize_map([e('a','1'),e('a','2')])
 def test_ok(self):
  e=lambda n,v:{'verification':0,'flags':0,'type':0,'name':n,'value':v,'serialize_error':0,'rec_d9_bit0':False,'rec_d9_bit7':False}
  self.assertEqual(m.serialize_map([e('a','1'),e('b','2')]),(0,'a=1; b=2; '))
if __name__=='__main__': unittest.main()
