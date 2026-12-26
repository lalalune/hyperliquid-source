
import sys, struct, unittest
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())

import abci_box_layouts_115 as m

def _elf(sections):
    names=b"\x00"; offs={}
    for name, *_ in sections:
        if name not in offs:
            offs[name]=len(names); names+=name.encode()+b"\x00"
    if ".shstrtab" not in offs:
        offs[".shstrtab"]=len(names); names+=b".shstrtab\x00"
    body=bytearray(b"\x00"*0x100)
    rows=[(0,0,0,0,0,0)]
    for name, typ, flags, addr, content in sections:
        off=len(body); body+=content
        rows.append((offs[name],typ,flags,addr,off,len(content)))
    shstr_off=len(body); body+=names
    rows.append((offs[".shstrtab"],3,0,0,shstr_off,len(names)))
    shoff=len(body); body+=b"\x00"*(64*len(rows))
    hdr=bytearray(64); hdr[:6]=b"\x7fELF\x02\x01"; hdr[6]=1
    struct.pack_into("<HHI",hdr,16,3,62,1)
    struct.pack_into("<Q",hdr,40,shoff)
    struct.pack_into("<HHH",hdr,58,64,len(rows),len(rows)-1)
    body[:64]=hdr
    for i,(no,typ,flags,addr,off,size) in enumerate(rows):
        struct.pack_into("<IIQQQQIIQQ",body,shoff+i*64,no,typ,flags,addr,off,size,0,0,1,0)
    return bytes(body)

class Dup(unittest.TestCase):
 def test_duplicate_text(self):
  data=_elf([(".text",1,6,0x1000,b"\x90"*8),(".text",1,6,0x2000,b"\x90"*8),
             (".rodata",1,2,0x3000,b"\x00"*8)])
  with self.assertRaises(ValueError): m._ranges(data)
 def test_single(self):
  data=_elf([(".text",1,6,0x1000,b"\x90"*8),(".rodata",1,2,0x3000,b"\x00"*8)])
  self.assertEqual(m._ranges(data),{".text":(0x1000,0x1008),".rodata":(0x3000,0x3008)})
if __name__=="__main__": unittest.main()
