import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import struct, types
# Stub the sibling readers fde_extents imports; the parser under test is real.
elf=types.ModuleType('elf_index'); rep=types.ModuleType('reproduce')
elf.sections=lambda data: []
elf.expected_unwind_count=lambda p: 0
elf.unwind_index=lambda data: (elf.secs, [])
rep.load_inventory=lambda *a: None
sys.modules['elf_index']=elf; sys.modules['reproduce']=rep
import fde_extents as m

def image(exec_flags):
    cie_body=bytes([1])+b'zR\0'+bytes([1,0x7c,16,1,0x1b])+b'\0\0\0'
    cie=struct.pack('<II',4+len(cie_body),0)+cie_body
    fde_pos=len(cie); field=fde_pos+8
    raw=0x2000-(0x1000+field)
    fde_body=struct.pack('<ii',raw,0x10)+b'\0'+b'\0\0\0'
    fde=struct.pack('<II',4+len(fde_body),fde_pos+4)+fde_body
    eh=cie+fde+struct.pack('<I',0)
    data=eh+struct.pack('<ii',0,0)  # .eh_frame_hdr: eh_frame_ptr disp 0
    elf.secs=[
        {'name':'.eh_frame','type':1,'flags':2,'address':0x1000,'offset':0,'size':len(eh)},
        {'name':'.eh_frame_hdr','type':1,'flags':2,'address':0xffc,'offset':len(eh),'size':8},
        {'name':'.text','type':1,'flags':exec_flags,'address':0x2000,'offset':0,'size':0x100},
    ]
    return data

class T(unittest.TestCase):
    def test_nonalloc_exec_section_cannot_back_fde(self):
        with self.assertRaises(ValueError):
            m.fde_extents(image(4))  # SHF_EXECINSTR without SHF_ALLOC
    def test_alloc_exec_section_backs_fde(self):
        summary,ordered,gaps=m.fde_extents(image(6))
        self.assertEqual([f['section'] for f in ordered],['.text'])
        self.assertIn('.text',summary['executable_sections'])
if __name__=='__main__': unittest.main()
