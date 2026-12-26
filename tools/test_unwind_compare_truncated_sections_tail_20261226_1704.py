
import sys, types, unittest, struct
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
for _n,_a in {'byte_progress':{'relaxation_bytes':lambda *a:None},'elf_index':{'sections':lambda d:[]},
 'fde_extents':{'INDIRECT_PCREL_SDATA4':0,'PCREL_SDATA4':0,'eh_frame_records':lambda d,s:({},[]),'parse_cie':lambda *a:None,'sdata4':lambda *a:None,'sleb':lambda *a:None,'uleb':lambda *a:None}}.items():
 _m=types.ModuleType(_n); [setattr(_m,k,v) for k,v in _a.items()]; sys.modules.setdefault(_n,_m)
import unwind_compare_115 as m
class Tail(unittest.TestCase):
 def img(self,data,secs):
  im=m.Image.__new__(m.Image); im.data=data; im.secs=secs; return im
 def test_truncated(self):
  secs={'.symtab':{'offset':0,'size':48},'.strtab':{'offset':48,'size':4}}
  with self.assertRaises(ValueError): list(self.img(bytes(24),secs)._symtab('.symtab','.strtab'))
  secs={'.text':{'address':0x1000,'offset':0,'size':0x20}}
  with self.assertRaises(ValueError): self.img(bytes(0x10),secs).body(0x1000,0x20)
  secs={'.eh_frame':{'address':0x1000,'offset':0,'size':0x20}}
  data=struct.pack('<I',0x40)+bytes(0x1c)
  with self.assertRaises(ValueError): self.img(data,secs)._record_bytes(0x1000)
 def test_complete(self):
  secs={'.text':{'address':0x1000,'offset':0,'size':4}}
  self.assertEqual(self.img(b'abcd',secs).body(0x1000,4),b'abcd')
if __name__=="__main__": unittest.main()
