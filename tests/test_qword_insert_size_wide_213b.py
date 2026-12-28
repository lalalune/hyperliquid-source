import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('qword_insert_grow_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(m.QwordInsertGrowError): m.new_capacity_for_size(1<<64)
  groups=[[]]; caps=[1]; refs={}
  with self.assertRaises(m.QwordInsertGrowError): m.append_group_element(groups,caps,1<<32,9,refs)
  self.assertEqual(groups,[[]]); self.assertEqual(refs,{})
 def test_ok(self):
  self.assertEqual(m.new_capacity_for_size(0),1); self.assertEqual(m.new_capacity_for_size(3),6)
  groups=[[]]; caps=[1]; refs={}
  self.assertEqual(m.append_group_element(groups,caps,0,9,refs),('inplace',1))
  self.assertEqual(groups,[[9]])
if __name__=='__main__': unittest.main()
