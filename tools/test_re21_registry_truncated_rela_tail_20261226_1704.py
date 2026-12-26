
import sys, types, unittest, struct
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
for _n,_a in {'elf_index':{'sections':lambda d:[],'unwind_index':lambda d:(None,[])},'fde_extents':{'eh_frame_records':lambda d,s:(None,[]),'uleb':lambda *a:None}}.items():
 _m=types.ModuleType(_n); [setattr(_m,k,v) for k,v in _a.items()]; sys.modules.setdefault(_n,_m)
import re21_registry_refresh115 as m
class Tail(unittest.TestCase):
 def img(self,data,size):
  im=m.Image.__new__(m.Image); im.data=data; im._relocations=None
  im.sections=[{'name':'.rela.dyn','type':4,'offset':0,'size':size}]; return im
 def test_truncated(self):
  with self.assertRaises(ValueError): self.img(bytes(24),48).relocations()
 def test_complete(self):
  out=self.img(struct.pack('<QQq',0x1000,8,0x2000),24).relocations()
  self.assertEqual(out[0x1000][0][:2],(8,0x2000))
if __name__=="__main__": unittest.main()
