import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import types
for _k in ('elf_index','fde_extents','accessor_parents'): sys.modules.pop(_k, None)
elf = types.ModuleType('elf_index')
elf.sections = lambda data: elf.secs
fde = types.ModuleType('fde_extents'); fde.fde_extents = lambda data: None
sys.modules['elf_index'] = elf; sys.modules['fde_extents'] = fde
import accessor_parents as m

# .rodata claims 0x100 bytes at file offset 0x80, but the image is
# only 0x84 bytes long: a read of the last claimed qword can return
# at most 4 real bytes.
elf.secs = [{'name': '.rodata', 'type': 1, 'flags': 2,
             'address': 0x1000, 'offset': 0x80, 'size': 0x100}]
DATA = bytes(0x84)

class T(unittest.TestCase):
    def test_read_past_eof_rejected_not_short(self):
        with self.assertRaises(ValueError):
            m.read(DATA, 0x10f8, 8)
    def test_in_file_read_ok(self):
        self.assertEqual(m.read(DATA, 0x1000, 4), bytes(4))
if __name__ == '__main__':
    unittest.main()
