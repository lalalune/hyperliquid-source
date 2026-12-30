import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('ingest_behind_check_115')
def gate(count,selector=lambda *a:1):
 src={"struct40":{"count":count,"link":{"selector":None,"array":[]}}}
 third={"f20":0,"f28":8,"f40":0,"f48":8,"f390":None};status={}
 return m.check_ingest_behind(src,third,selector,status),status
class T(unittest.TestCase):
 def test_rebound_refused(self):
  orig=m.MASK32;m.MASK32=0xFF
  try:
   with self.assertRaises(ValueError):m.wrap32(0x100)
  finally:m.MASK32=orig
  orig=m.MASK64;m.MASK64=0xFF
  try:
   with self.assertRaises(ValueError):gate(2)
  finally:m.MASK64=orig
  orig=m.BOTTOM_MSG;m.BOTTOM_MSG="foreign"
  try:
   with self.assertRaises(ValueError):gate(2)
  finally:m.BOTTOM_MSG=orig
 def test_pinned_still_works(self):
  self.assertEqual(m.wrap32(0x100000001),1);self.assertEqual(gate(1)[1]["code"],0);self.assertIn("bottommost",gate(2)[1]["message"])

if __name__=='__main__':unittest.main()
