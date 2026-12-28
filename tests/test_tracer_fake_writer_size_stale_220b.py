import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m=load('tracer_get115')
class T(unittest.TestCase):
 def test_bad(self):
  w=m.FakeWriter(file_size=90);t=m.Tracer(m.FakeClock(1),max_trace_file_size=100,writer=w)
  self.assertTrue(t.get(1,b'key').ok());self.assertGreater(w.get_file_size(),100)
  self.assertTrue(t.get(1,b'key').ok());self.assertEqual(w.write_calls,1)
 def test_ok(self):
  w=m.FakeWriter(file_size=0);t=m.Tracer(m.FakeClock(1),max_trace_file_size=10**9,writer=w)
  t.get(1,b'key');t.get(1,b'key');self.assertEqual(w.write_calls,2)
