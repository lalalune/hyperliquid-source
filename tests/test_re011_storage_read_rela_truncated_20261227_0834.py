import sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import re011_storage_read115 as m

def image(data, secs):
    img = m.Image.__new__(m.Image)
    img.data, img.secs, img._relocs = data, secs, None
    return img

class T(unittest.TestCase):
    def test_truncated_rela(self):
        secs = [{'name': '.rela.dyn', 'type': 4, 'address': 0x1000,
                 'offset': 0, 'size': 48, 'flags': 2}]
        with self.assertRaises(ValueError):
            image(bytes(24), secs).relocations()
    def test_negative_offset_read(self):
        secs = [{'name': '.text', 'type': 1, 'address': 0x1000,
                 'offset': -4, 'size': 16, 'flags': 6}]
        with self.assertRaises(ValueError):
            image(bytes(range(16)), secs).read(0x1000, 4)
    def test_valid_read(self):
        secs = [{'name': '.text', 'type': 1, 'address': 0x1000,
                 'offset': 0, 'size': 16, 'flags': 6}]
        self.assertEqual(image(bytes(range(16)), secs).read(0x1000, 4),
                         bytes(range(4)))
if __name__ == '__main__':
    unittest.main()
