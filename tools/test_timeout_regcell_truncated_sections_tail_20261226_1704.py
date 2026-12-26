
import sys, unittest, struct
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import timeout_cache_regcell_paths_static as m
class Tail(unittest.TestCase):
 def test_truncated(self):
  with self.assertRaises(ValueError): m.pt_loads(bytes(0x10))
  with self.assertRaises(ValueError): m.rela_map(bytes(0x20),{'.rela.dyn':(4,0,0,48,0,24)})
  with self.assertRaises(ValueError): m.rela_map(bytes(0x40),{'.rela.dyn':(4,0,0,25,0,24)})
  with self.assertRaises(ValueError): m.rela_map(bytes(0x40),{'.rela.dyn':(4,0,0,24,0,0)})
  hdr=bytearray(0x20); struct.pack_into('<I',hdr,8,10)
  with self.assertRaises(ValueError): m.fde_starts(bytes(hdr),{'.eh_frame_hdr':(0,0x1000,0,len(hdr),0,0)})
 def test_complete(self):
  data=bytearray(0x40); struct.pack_into('<QqQ',data,0,0x2000,8,0x3000)
  rel,glob=m.rela_map(bytes(data),{'.rela.dyn':(4,0,0,24,0,24)}); self.assertEqual(rel,{0x2000:0x3000})
  hdr=bytearray(0x20); struct.pack_into('<I',hdr,8,1); struct.pack_into('<i',hdr,12,0x10)
  self.assertEqual(m.fde_starts(bytes(hdr),{'.eh_frame_hdr':(0,0x1000,0,len(hdr),0,0)}),[0x1010])
if __name__=="__main__": unittest.main()
