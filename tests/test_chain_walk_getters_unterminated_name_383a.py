import importlib.util, os, sys, unittest
from pathlib import Path
def load(name, src):
    p = os.environ.get('MODULE_PATH')
    spec = importlib.util.spec_from_file_location(name, p)
    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
    spec.loader.exec_module(mod); return mod
m=load('chain_walk_getters_census_383a','research/work-items/RE-001-chain-walk-getters-115/census.py')
class T(unittest.TestCase):
 def build(self,table):
  import struct as st
  data=bytearray(256)
  st.pack_into('<Q',data,40,64); st.pack_into('<HHH',data,58,64,2,1)
  st.pack_into('<IIQQQQIIQQ',data,64,1,1,6,0x1000,0,16,0,0,16,0)
  st.pack_into('<IIQQQQIIQQ',data,128,0,3,0,0,192,len(table),0,0,1,0)
  data[192:192+len(table)]=table
  return bytes(data)
 def test_bug(self):
  self.assertEqual(m.elf_sections(self.build(b'\x00.text'))[0]['name'],'.text')
 def test_ok(self):
  self.assertEqual(m.elf_sections(self.build(b'\x00.text\x00'))[0]['name'],'.text')
