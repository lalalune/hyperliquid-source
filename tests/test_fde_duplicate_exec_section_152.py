import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import struct, types
for _k in ('elf_index','reproduce','fde_extents'): sys.modules.pop(_k, None)
elf = types.ModuleType('elf_index'); rep = types.ModuleType('reproduce')
elf.sections = lambda data: []
elf.expected_unwind_count = lambda p: 0
elf.unwind_index = lambda data: (elf.secs, [])
rep.load_inventory = lambda *a: None
sys.modules['elf_index'] = elf; sys.modules['reproduce'] = rep
import fde_extents as m

def image(two_text):
    cie_body = bytes([1]) + b'zR\0' + bytes([1, 0x7c, 16, 1, 0x1b]) + b'\0\0\0'
    cie = struct.pack('<II', 4 + len(cie_body), 0) + cie_body
    fde_pos = len(cie); field = fde_pos + 8
    raw = 0x2000 - (0x1000 + field)
    fde_body = struct.pack('<ii', raw, 0x10) + b'\0' + b'\0\0\0'
    fde = struct.pack('<II', 4 + len(fde_body), fde_pos + 4) + fde_body
    eh = cie + fde + struct.pack('<I', 0)
    data = eh + struct.pack('<ii', 0, 0)
    elf.secs = [
        {'name': '.eh_frame', 'type': 1, 'flags': 2, 'address': 0x1000,
         'offset': 0, 'size': len(eh)},
        {'name': '.eh_frame_hdr', 'type': 1, 'flags': 2, 'address': 0xffc,
         'offset': len(eh), 'size': 8},
        {'name': '.text', 'type': 1, 'flags': 6, 'address': 0x2000,
         'offset': 0, 'size': 0x100},
    ]
    if two_text:
        elf.secs.append({'name': '.text', 'type': 1, 'flags': 6,
                         'address': 0x3000, 'offset': 0, 'size': 0x80})
    return data

class T(unittest.TestCase):
    def test_duplicate_exec_section_name_rejected(self):
        with self.assertRaises(ValueError):
            m.fde_extents(image(True))
    def test_single_text_section_ok(self):
        summary, ordered, gaps = m.fde_extents(image(False))
        self.assertEqual(summary['fde_records'], 1)
        self.assertIn('.text', summary['executable_sections'])
if __name__ == '__main__':
    unittest.main()
