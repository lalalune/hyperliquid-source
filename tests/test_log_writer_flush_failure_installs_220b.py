import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m=load('log_writer_add_compression_type_record115')
class T(unittest.TestCase):
 def run_case(self,flush_code):
  w=m.Writer(compression_type=7,manual_flush=False,compress=11,buffer=22)
  created=[]
  s,ev=m.add_compression_type_record(w,lambda *a:m.Status.ok(),lambda *a:m.Status(code=flush_code),lambda *a:created.append(a) or 99)
  return w,s,created
 def test_bad(self):
  w,s,created=self.run_case(5)
  self.assertEqual(s.code,5);self.assertEqual(created,[])
  self.assertEqual((w.compress,w.buffer,w.freed_buffers),(11,22,[]))
 def test_ok(self):
  w,s,created=self.run_case(0)
  self.assertEqual(s.code,0);self.assertEqual(len(created),1)
  self.assertEqual(w.compress,99);self.assertEqual(w.freed_buffers,[22])
