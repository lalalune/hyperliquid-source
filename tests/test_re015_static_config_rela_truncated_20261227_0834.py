import sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import re015_static_config_115 as m

class T(unittest.TestCase):
    def test_truncated_rela(self):
        secs = [{'name': '.rela.dyn', 'type': 4, 'address': 0x1000,
                 'offset': 0, 'size': 48, 'flags': 2}]
        with self.assertRaises(ValueError):
            m.relative_relocations(bytes(24), secs)
    def test_negative_offset_span(self):
        secs = [{'name': '.text', 'type': 1, 'address': 0x1000,
                 'offset': -4, 'size': 16, 'flags': 6}]
        with self.assertRaises(ValueError):
            m.span(bytes(range(16)), secs, 0x1000, 4)
    def test_valid_span(self):
        secs = [{'name': '.text', 'type': 1, 'address': 0x1000,
                 'offset': 0, 'size': 16, 'flags': 6}]
        self.assertEqual(m.span(bytes(range(16)), secs, 0x1000, 4)[1],
                         bytes(range(4)))
if __name__ == '__main__':
    unittest.main()
