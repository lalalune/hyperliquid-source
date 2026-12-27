import sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import re010_cancel_routing_115 as m

class T(unittest.TestCase):
    def test_truncated_rela(self):
        secs = [{'name': '.rela.dyn', 'type': 4, 'address': 0x1000,
                 'offset': 0, 'size': 48, 'flags': 2}]
        with self.assertRaises(ValueError):
            m.relocs(bytes(24), secs)
    def test_negative_offset_read(self):
        secs = [{'name': '.text', 'type': 1, 'address': 0x1000,
                 'offset': -4, 'size': 16, 'flags': 6}]
        with self.assertRaises(ValueError):
            m.at(bytes(range(16)), secs, 0x1000, 4)
    def test_valid_rela(self):
        import struct
        data = struct.pack('<QQq', 0x2000, 8, 0x3000)
        secs = [{'name': '.rela.dyn', 'type': 4, 'address': 0x1000,
                 'offset': 0, 'size': 24, 'flags': 2}]
        self.assertEqual(m.relocs(data, secs)[0x2000][:2], (8, 0x3000))
if __name__ == '__main__':
    unittest.main()
