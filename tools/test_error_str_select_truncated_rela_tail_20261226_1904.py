
import sys, struct, unittest
sys.path.insert(0, __import__('pathlib').Path(__file__).resolve().parent.as_posix())

import hashlib
from unittest import mock
import error_str_select_static as m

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

A=0x1000
def _image(rela):
 text=bytearray(0x2100)
 body=bytes(range(0x10)); text[:0x10]=body
 text[0x1000:0x1000+17]=b"invalid character"
 text[0x1020:0x1020+14]=b"invalid length"
 for va in (0x1800,0x1900):
  struct.pack_into("<I",text,va-A,4); text[va-A+4:va-A+8]=b"\x01\x02\x03\x04"
 data=_elf([(".text",1,6,A,bytes(text)),(".rela.dyn",4,2,0x8000,rela)])
 spec={"owner":{"start":A,"end":A+0x10,"bytes_hex":body.hex(),
   "body_sha256":hashlib.sha256(body).hexdigest(),"file_offset":0x100,
   "rip_bindings":{},"instructions":0,
   "fde_bytes_hex":bytes(text[0x800:0x808]).hex(),
   "cie_bytes_hex":bytes(text[0x900:0x908]).hex()},
  "opcodes":{},
  "strings":{"8192":{"length":17,"bytes_hex":b"invalid character".hex()},
             "8224":{"length":14,"bytes_hex":b"invalid length".hex()}},
  "vtable_slot":{"address":0x3000,"reloc_info":8},
  "parameters":{"length_factor":3,"xor_immediate":1,"length_base":14,
                "zero_pointer":8192,"nonzero_pointer":8224}}
 return data,spec
def _analyze(rela):
 data,spec=_image(rela)
 frames=[{"start":A,"end":A+0x10,"fde":0x1800,"cie":0x1900}]
 with mock.patch.object(m,"specification",return_value=spec), \
      mock.patch.object(m,"fde_extents",return_value=(None,frames,None)):
  return m.analyze(data)
class Tail(unittest.TestCase):
 def test_truncated_rela(self):
  rela=struct.pack("<QQq",0x3000,8,A)+b"\x00"*12
  with self.assertRaises(ValueError): _analyze(rela)
 def test_duplicate_rela(self):
  rela=struct.pack("<QQq",0x4000,8,A)+struct.pack("<QQq",0x3000,8,A)
  with self.assertRaises(ValueError): _analyze(rela)
 def test_complete(self):
  out=_analyze(struct.pack("<QQq",0x3000,8,A))
  self.assertEqual(out["owner"]["start"],hex(A))
if __name__=="__main__": unittest.main()
