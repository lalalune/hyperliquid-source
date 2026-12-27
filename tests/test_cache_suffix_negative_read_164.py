import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    override = os.environ.get('MODULE_PATH')
    if override:
        sys.path.insert(0, str(Path(override).parent))
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    sys.path.insert(0, str(root/'tools'))
    return importlib.import_module(name)
import unittest
import struct
def elf(text_flags):
    names=b'\x00.eh_frame_hdr\x00.eh_frame\x00.text\x00.shstrtab\x00'
    offs={}; pos=1
    for n in ('.eh_frame_hdr','.eh_frame','.text','.shstrtab'):
        offs[n]=pos; pos+=len(n)+1
    hdr=bytes([1,0x1b,3,0x3b])+struct.pack('<iI',0x1000,1)+struct.pack('<ii',0x2000,0x1000)
    frame=bytes(range(16)); text=bytes(range(16))
    body=bytearray(64); contents=[]
    def place(raw):
        o=len(body); body.extend(raw); return o
    hdr_off=place(hdr); frame_off=place(frame); text_off=place(text); names_off=place(names)
    shoff=len(body)
    secs=[(0,0,0,0,0,0),(offs['.eh_frame_hdr'],1,2,0x4000,hdr_off,len(hdr)),
          (offs['.eh_frame'],1,2,0x5000,frame_off,len(frame)),
          (offs['.text'],1,text_flags,0x6000,text_off,len(text)),
          (offs['.shstrtab'],3,0,0,names_off,len(names))]
    for name,typ,flags,addr,off,size in secs:
        body.extend(struct.pack('<IIQQQQIIQQ',name,typ,flags,addr,off,size,0,0,1,0))
    body[:16]=b'\x7fELF\x02\x01'+bytes(10)
    struct.pack_into('<HHIQQQIHHHHHH',body,16,2,62,1,0,0,shoff,0,64,0,0,64,len(secs),4)
    body.extend(bytes(max(0,shoff+64*len(secs)-len(body))))
    return bytes(body)
m=load('cache_suffix_static')
class T(unittest.TestCase):
    def test_negative_length_is_refused(self):
        with self.assertRaises(ValueError): m.read(elf(6),0x6000,-1)
    def test_ordinary_read_still_pins_bytes(self):
        self.assertEqual(m.read(elf(6),0x6000,4)[1],bytes(range(4)))

if __name__=='__main__': unittest.main()
