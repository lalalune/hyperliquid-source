import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('skiplist_holder_115')
class T(unittest.TestCase):
 def test_install_over_live_refused(self):
  slot=m.SharedPtrSlot(); first=m.build_skiplist_holder(1)
  slot.install_separate(first)
  with self.assertRaises(ValueError): slot.install_inplace(m.build_skiplist_holder(2))
  with self.assertRaises(ValueError): slot.install_separate(m.build_skiplist_holder(3))
  self.assertIs(slot.object,first)
 def test_ok_after_release(self):
  slot=m.SharedPtrSlot(); slot.install_separate(m.build_skiplist_holder(1))
  self.assertTrue(slot.release_old())
  slot.install_inplace(m.build_skiplist_holder(2))
  self.assertEqual(slot.object.field_0x20,2)
if __name__=='__main__': unittest.main()
