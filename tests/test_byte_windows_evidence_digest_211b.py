import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import json,tempfile
m=load('byte_windows_io')
def setup(root):
 reg=Path(root)/'research'; reg.mkdir(parents=True)
 (reg/'byte-windows.json').write_text(json.dumps({'schema_version':1,'windows':[{'id':'w1','v':1}]}))
 return reg/'byte-windows.json'
class T(unittest.TestCase):
 def test_bad(self):
  with tempfile.TemporaryDirectory() as td:
   idx=setup(td); before=idx.read_text()
   with self.assertRaises(ValueError):
    m.replace_windows(td,{'w1':{'id':'w1','v':2}},evidence_sha256={'../../etc/passwd':'not-a-digest'})
   self.assertEqual(idx.read_text(),before)
 def test_ok(self):
  with tempfile.TemporaryDirectory() as td:
   idx=setup(td)
   m.replace_windows(td,{'w1':{'id':'w1','v':2}},evidence_sha256={'research/evidence.json':'a'*64})
   data=json.loads(idx.read_text())
   self.assertEqual(data['windows'],[{'id':'w1','v':2}])
   self.assertEqual(data['evidence_sha256'],{'research/evidence.json':'a'*64})
if __name__=='__main__': unittest.main()
