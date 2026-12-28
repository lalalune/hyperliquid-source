import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path

def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('sync_without_flush115')
class T(unittest.TestCase):
 def writer(self): return {"seen_error":True,"io_tracer":None,"fs_tracer":None}
 def test_bogus_site_refused(self):
  with self.assertRaises(ValueError):
   m.sync_without_flush(self.writer(),True,new_throws="prev_errror")
 def test_controls(self):
  out=m.sync_without_flush(self.writer(),True)
  self.assertEqual(out["status"]["code"],5)
  with self.assertRaises(m.BadAlloc):
   m.sync_without_flush(self.writer(),True,new_throws="prev_error")
