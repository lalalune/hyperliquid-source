import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import struct, tempfile
import elf_index as e
def build():
    names=b'\0.text\0.eh_frame_hdr\0.eh_frame\0.note\0.bss\0.shstrtab\0'
    def off(name): return names.index(b'\0'+name.encode()+b'\0')+1
    data=bytearray(0x400)
    data[:6]=b'\x7fELF\x02\x01'
    struct.pack_into('<Q',data,24,0x1000)
    # .text 0x100, hdr 0x110, frame 0x130, note 0x140, shstrtab 0x180, shoff 0x200
    struct.pack_into('<BBBB',data,0x110,1,0x1b,0x03,0x3b)
    struct.pack_into('<i',data,0x114,0x3000-(0x2000+4))
    struct.pack_into('<I',data,0x118,1)
    struct.pack_into('<ii',data,0x11c,0x1000-0x2000,0x3000-0x2000)
    data[0x180:0x180+len(names)]=names
    secs=[(0,0,0,0,0,0),('.text',1,0x6,0x1000,0x100,0x10),
          ('.eh_frame_hdr',1,0x2,0x2000,0x110,20),('.eh_frame',1,0x2,0x3000,0x130,0x10),
          ('.note',7,0x4,0x4000,0x140,4),('.bss',8,0x6,0x5000,0x150,0x10),
          ('.shstrtab',3,0,0,0x180,len(names))]
    for i,(name,typ,flags,addr,offset,size) in enumerate(secs):
        struct.pack_into('<IIQQQQIIQQ',data,0x200+i*64,off(name) if name else 0,typ,flags,addr,offset,size,0,0,1,0)
    struct.pack_into('<Q',data,40,0x200)
    struct.pack_into('<HHH',data,58,64,len(secs),6)
    return bytes(data)
class T(unittest.TestCase):
    def test_summary_lists_only_loaded_executable_sections(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); binary=root/'bin'; binary.write_bytes(build())
            summary=e.generate(binary, root/'out')
            self.assertEqual([s['name'] for s in summary['executable_sections']],['.text'])
            self.assertEqual(summary['unwind_entries'],1)
if __name__=='__main__': unittest.main()
