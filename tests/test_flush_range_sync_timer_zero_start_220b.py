import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m=load('writable_file_writer_flush115')
class T(unittest.TestCase):
 def state(self,pairs):
  return m.make_writer({'alignment':4096,'capacity':4096,'cursize':0,'filesize':2*1024*1024,'bytes_per_sync':1,'last_sync_size':0,'perf_level':3,'clock_pairs':pairs})
 def test_bad(self):
  st=self.state([(0,0),(0,500)]);s=m.flush(st,m.IO_TOTAL)
  self.assertEqual(s.code,0);self.assertEqual(st.range_sync_nanos,500)
  self.assertIn('timer_guard_stop',[e['op'] for e in st.events])
 def test_ok(self):
  st=self.state([(0,100),(0,600)]);s=m.flush(st,m.IO_TOTAL)
  self.assertEqual(s.code,0);self.assertEqual(st.range_sync_nanos,500)
