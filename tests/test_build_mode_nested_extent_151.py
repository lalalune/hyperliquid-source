import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import types
elf=types.ModuleType('elf_index'); elf.sections=lambda data: []
sys.modules['elf_index']=elf
import build_mode_arg_selection as m
class T(unittest.TestCase):
    def test_nested_extent_still_contains(self):
        extents=[(0x1000,0x1100),(0x1010,0x1020)]
        self.assertEqual(m.extent_of(extents,0x1080),(0x1000,0x1100))
    def test_most_specific_extent_wins(self):
        extents=[(0x1000,0x1100),(0x1000,0x1040)]
        self.assertEqual(m.extent_of(extents,0x1010),(0x1000,0x1040))
    def test_miss_raises(self):
        with self.assertRaises(ValueError):
            m.extent_of([(0x1000,0x1100)],0x1100)
if __name__=='__main__': unittest.main()
