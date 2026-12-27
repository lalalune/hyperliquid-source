import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import struct, types
# Stub the sibling readers accessor_parents imports; the reader under test is real.
elf = types.ModuleType('elf_index'); fde = types.ModuleType('fde_extents')
current = []
elf.sections = lambda data: current
fde.fde_extents = lambda data: (None, [], None)
sys.modules['elf_index'] = elf; sys.modules['fde_extents'] = fde
import accessor_parents as m

RECORD = struct.pack('<QQq', 0, 8, 0x2000)  # RELATIVE slot 0 -> 0x2000

def relocations(declared_size, data):
    current[:] = [{'name': '.rela.dyn', 'type': 4, 'flags': 2,
                   'address': 0, 'offset': 0, 'size': declared_size}]
    return m.relocations(data)

class T(unittest.TestCase):
    def test_section_extending_past_eof_is_refused(self):
        # Declares two records; the file holds only the first. The
        # short slice must not silently read as a one-record table.
        with self.assertRaises(ValueError):
            relocations(48, RECORD)
        # A remainder that is not whole records must refuse as
        # ValueError too, not crash inside struct.
        with self.assertRaises(ValueError):
            relocations(48, RECORD + b'\0'*6)
    def test_whole_section_still_reads(self):
        out = relocations(24, RECORD)
        self.assertEqual(out, {'map': {0: {'type': 8, 'addend': 0x2000}}})
if __name__=='__main__': unittest.main()
