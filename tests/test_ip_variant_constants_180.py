import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('ip_variant_json_2ff40_115')
def run():
 buf=m.Buffer(16);ctx=[buf]
 def writer(value,ctx):ctx[0].append_bytes(b"1");return 0
 assert m.write_ip_variant(None,ctx,writer)==0;return buf.bytes()
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("KEY",b"Xx"),("OPEN_BRACE",0x5B),("KEY_ADDRESS",0x1234)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):run()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):self.assertEqual(run(),b'{"Ip":1}')

if __name__=='__main__':unittest.main()
