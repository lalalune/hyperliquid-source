
import sys, unittest, struct
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import timeout_cache_count148_owner_static as m
def elf(sections):
 # sections: list of (type,offset,size,link,entsize); header+sh table at 0x40
 data=bytearray(0x40+64*len(sections)+0x100)
 struct.pack_into('<Q',data,0x28,0x40); struct.pack_into('<H',data,0x3a,64); struct.pack_into('<H',data,0x3c,len(sections))
 for i,(typ,off,size,link,ent) in enumerate(sections):
  struct.pack_into('<I',data,0x40+64*i+4,typ); struct.pack_into('<QQ',data,0x40+64*i+24,off,size)
  struct.pack_into('<I',data,0x40+64*i+40,link); struct.pack_into('<Q',data,0x40+64*i+56,ent)
 return data
class Tail(unittest.TestCase):
 def test_truncated(self):
  with self.assertRaises(ValueError): m.pt_loads(bytes(0x10))
  with self.assertRaises(ValueError): m.rela_map(bytes(elf([(4,0x1000,48,0,24)])))
  with self.assertRaises(ValueError): m.rela_map(bytes(elf([(4,0x100,25,0,24)])))
  with self.assertRaises(ValueError): m.rela_map(bytes(elf([(4,0x100,24,0,0)])))
 def test_complete(self):
  data=elf([(4,0x100,24,0,24)]); struct.pack_into('<QqQ',data,0x100,0x2000,8,0x3000)
  rel,glob=m.rela_map(bytes(data)); self.assertEqual(rel,{0x2000:0x3000})
if __name__=="__main__": unittest.main()
