import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('slot_lookup_append_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(m.SlotLookupError): m.make_element(flag=256)
  slots=[m.make_slot()]; acc=m.make_accumulator([m.make_group(cap=1)]); el=m.make_element(key=7,flag=1)
  with self.assertRaises(m.SlotLookupError): m.slot_lookup(slots,acc,el,1<<32)
 def test_ok(self):
  slots=[m.make_slot(chain1=[7])]; acc=m.make_accumulator([m.make_group(cap=1)])
  el=m.make_element(key=7,lo=3,hi=10,flag=1)
  self.assertEqual(m.slot_lookup(slots,acc,el,0),'leaf'); self.assertEqual(acc['fb0'],7)
if __name__=='__main__': unittest.main()
