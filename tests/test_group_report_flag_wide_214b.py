import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('group_report_formatter_115')
def obj(**kw):
 o={'flag_a90':1,'count':1,'af8':0.0,'af0':0,'arr18':[7],'max_score':1.5,'bd0':0,'bc8':0,'b38':0}; o.update(kw); return o
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.format_group_report(obj(flag_a90=256,count=2,af8=2.0),[(0,8),(0,8)])
  with self.assertRaises(ValueError): m.format_group_report(obj(count=(1<<32)+2),[(0,8),(0,8)])
 def test_ok(self):
  self.assertEqual(m.format_group_report(obj(),[(0,16)]),'files[2] max score 1.50')
if __name__=='__main__': unittest.main()
