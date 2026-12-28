import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)

m=load('writable_file_writer_writedirect115')
class T(unittest.TestCase):
 def state(self,grants):
  return m.make_writer({'alignment':4096,'capacity':8192,'cursize':4096,'buf_hex':'61'*4096,'rate_limiter_grants':grants})
 def test_bad(self):
  st=self.state([0]);s=m.write_direct(st,m.IO_LOW)
  self.assertNotEqual(s.code,0);self.assertTrue(st.seen_error)
  self.assertEqual(st.next_write_offset,0);self.assertEqual(st.buf.cursize,4096);self.assertEqual(len(st.file.image),0)
 def test_ok(self):
  st=self.state([4096]);s=m.write_direct(st,m.IO_LOW)
  self.assertEqual(s.code,0);self.assertEqual(st.next_write_offset,4096);self.assertEqual(len(st.file.image),4096)
