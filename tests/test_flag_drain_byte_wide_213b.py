import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('flag_drain_wait_51ab0_115')
class T(unittest.TestCase):
 def test_bad(self):
  d=m.DrainWait()
  with self.assertRaises(ValueError): d.run(m.Holder(flag_drain=256))
  self.assertNotIn(('teardown',m.TEARDOWN_ARG),d.trace)
  with self.assertRaises(ValueError): m.DrainWait().run(m.Holder(flag_wait=256,watched=object()))
  with self.assertRaises(ValueError): m.DrainWait().run(m.Holder(flag_wait=True,watched=1<<64))
  holder=m.Holder(flag_wait=True,watched=object())
  d=m.DrainWait(on_mutex_lock=lambda:1<<32,on_wait=lambda:setattr(holder,'watched',None))
  with self.assertRaises(ValueError): d.run(holder)
 def test_ok(self):
  d=m.DrainWait(); d.run(m.Holder(flag_drain=True,flag_wait=False))
  self.assertIn(('teardown',m.TEARDOWN_ARG),d.trace)
if __name__=='__main__': unittest.main()
