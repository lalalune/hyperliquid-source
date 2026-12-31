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
m=load('elf_index')
def elf(count):
    names=b'\x00.eh_frame_hdr\x00.eh_frame\x00.text\x00.shstrtab\x00'
    offs={}; pos=1
    for n in ('.eh_frame_hdr','.eh_frame','.text','.shstrtab'):
        offs[n]=pos; pos+=len(n)+1
    hdr=bytes([1,0x1b,3,0x3b])+struct.pack('<iI',0x5000-0x4004,count)
    if count: hdr+=struct.pack('<ii',0x6000-0x4000,0x5000-0x4000)
    frame=bytes(16); text=bytes(16)
    body=bytearray(64); contents=[]
    def place(raw):
        o=len(body); body.extend(raw); return o
    hdr_off=place(hdr); frame_off=place(frame); text_off=place(text); names_off=place(names)
    shoff=len(body)
    secs=[(0,0,0,0,0,0),(offs['.eh_frame_hdr'],1,2,0x4000,hdr_off,len(hdr)),
          (offs['.eh_frame'],1,2,0x5000,frame_off,len(frame)),
          (offs['.text'],1,6,0x6000,text_off,len(text)),
          (offs['.shstrtab'],3,0,0,names_off,len(names))]
    for name,typ,flags,addr,off,size in secs:
        body.extend(struct.pack('<IIQQQQIIQQ',name,typ,flags,addr,off,size,0,0,1,0))
    body[:16]=b'\x7fELF\x02\x01'+bytes(10)
    struct.pack_into('<HHIQQQIHHHHHH',body,16,2,62,1,0,0,shoff,0,64,0,0,64,len(secs),4)
    return bytes(body)
class T(unittest.TestCase):
    def test_empty_unwind_table_is_refused(self):
        with self.assertRaises(ValueError): m.unwind_index(elf(0))
    def test_one_entry_still_indexes(self):
        secs,entries=m.unwind_index(elf(1))
        self.assertEqual([e['start'] for e in entries],[0x6000])

if __name__=='__main__': unittest.main()
