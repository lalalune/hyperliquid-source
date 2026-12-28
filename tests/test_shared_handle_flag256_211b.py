import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('shared_handle_copy_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(TypeError): m.Selector(256)
  with self.assertRaises(TypeError): m.ControlBlock(1<<32)
  h=m.Holder(('a',None),1<<64,('b',None))
  with self.assertRaises(TypeError): m.copy_active_handle(h)
 def test_ok(self):
  cb=m.ControlBlock(5)
  h=m.Holder(('a',cb),m.Selector(0),('b',None))
  self.assertEqual(m.copy_active_handle(h),('a',cb,'lock'))
  self.assertEqual(cb.count,6)
  h2=m.Holder(('a',None),m.Selector(1),('b',None))
  self.assertEqual(m.copy_active_handle(h2,1),('b',None,None))
if __name__=='__main__': unittest.main()
