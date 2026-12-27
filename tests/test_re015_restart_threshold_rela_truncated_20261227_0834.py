import sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import re015_restart_threshold_115 as m

class T(unittest.TestCase):
    def test_truncated_rela(self):
        secs = [{'name': '.rela.dyn', 'type': 4, 'address': 0x1000,
                 'offset': 0, 'size': 48, 'flags': 2}]
        with self.assertRaises(ValueError):
            m.find_relocations(bytes(24), secs, [('r', 0x2000, 0x3000)])
    def test_lsda_section_past_eof(self):
        data = bytes([0xff, 0xff, 1, 0]) + bytes(6)
        secs = [{'name': '.gcc_except_table', 'type': 1, 'address': 0x1000,
                 'offset': 0, 'size': 100, 'flags': 2}]
        fde = {'lsda': 0x1000, 'start': 0x2000, 'end': 0x2010, 'role': 'x'}
        with self.assertRaises(ValueError):
            m.parse_lsda(data, secs, fde)
if __name__ == '__main__':
    unittest.main()
