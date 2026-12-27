import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('element_reset_115')
def obj():
 return {"array_0x80":{"elements":[],"live":0},"array_0xc8":{"elements":[],"live":0},"array_0xe0":{"elements":[],"live":0},"field_0xf8":0,"field_0x110":0,"buf_0x08":bytearray(b"x"),"buf_0x28":bytearray(b"x"),"buf_0x138":bytearray(b"x"),"buf_0x160":bytearray(b"x"),"block_0x48":bytearray(0x38),"list_0xa8":{"head":None}}
class T(unittest.TestCase):
 def test_rebound_refused(self):
  orig=m.MASK64;m.MASK64=0xFF
  try:
   with self.assertRaises(ValueError):m.element_reset(obj(),lambda a:None)
  finally:m.MASK64=orig
 def test_pinned_still_works(self):self.assertEqual(m.element_reset(obj(),lambda a:None),{"deletes":[],"node_calls":[]})

if __name__=='__main__':unittest.main()
