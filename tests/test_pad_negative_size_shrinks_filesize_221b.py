import importlib,importlib.util,os,sys,types,unittest
from pathlib import Path

def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('writable_file_writer_pad115')
class T(unittest.TestCase):
 def test_negative_refused(self):
  st=m.make_writer({"capacity":64,"cursize":0,"filesize":100})
  with self.assertRaises(ValueError): m.pad(st,-5,0)
  self.assertEqual(st.filesize,100);self.assertFalse(st.pending_sync)
 def test_controls(self):
  st=m.make_writer({"capacity":64,"cursize":0,"filesize":100})
  s=m.pad(st,3,0);self.assertTrue(s.is_ok());self.assertEqual(st.filesize,103)
  st=m.make_writer({"capacity":64,"cursize":0,"filesize":100})
  s=m.pad(st,0,0);self.assertTrue(s.is_ok());self.assertEqual(st.filesize,100)
