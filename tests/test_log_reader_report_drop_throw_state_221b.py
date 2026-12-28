import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path

def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('log_reader_read_more115')
class T(unittest.TestCase):
 def test_throwing_reporter_still_terminal(self):
  r=m.Reader(buffer=b"abc");drop=[9];err=[123]
  def boom(n,state): raise RuntimeError("reporter down")
  with self.assertRaises(RuntimeError):
   m.read_more(r,drop,err,lambda *a:(False,b"xy",b"s"),boom)
  self.assertTrue(r.read_error);self.assertEqual(err[0],m.K_EOF);self.assertEqual(r.buffer,b"")
 def test_ok_control(self):
  r=m.Reader();drop=[0];err=[0];calls=[]
  ok,ev=m.read_more(r,drop,err,lambda *a:(False,b"",b"s"),lambda n,s:calls.append((n,s)))
  self.assertFalse(ok);self.assertTrue(r.read_error);self.assertEqual(err[0],m.K_EOF);self.assertEqual(calls,[(m.K_BLOCK_SIZE,b"s")])
