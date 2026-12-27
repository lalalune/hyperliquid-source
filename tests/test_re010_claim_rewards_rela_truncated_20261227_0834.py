import sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import struct
import re010_claim_rewards_115 as m

def image(data, secs, relocations=()):
    img = m.Image.__new__(m.Image)
    img.data, img.secs, img.relocations = data, secs, list(relocations)
    return img

class T(unittest.TestCase):
    def test_truncated_rela(self):
        secs = [{'name': '.rela.dyn', 'type': 4, 'address': 0x1000,
                 'offset': 0, 'size': 48, 'flags': 2}]
        with self.assertRaises(ValueError):
            image(bytes(24), secs)._relocations()
    def test_truncated_dynstr_resolves_nothing(self):
        data = bytearray(512)
        slot = 0x1100
        data[0:6] = b'\xff\x15' + struct.pack('<i', slot - 0x1006)
        struct.pack_into('<I', data, 64 + 24, 1)  # dynsym[1].st_name
        data[129:136] = b'memcpy\x00'
        secs = [
            {'name': '.text', 'type': 1, 'address': 0x1000, 'offset': 0,
             'size': 512, 'flags': 6},
            {'name': '.dynsym', 'type': 11, 'address': 0, 'offset': 64,
             'size': 48, 'flags': 2},
            {'name': '.dynstr', 'type': 3, 'address': 0, 'offset': 128,
             'size': 1000, 'flags': 2},
        ]
        img = image(bytes(data), secs, [(slot, (1 << 32) | 6, 0, 0)])
        with self.assertRaises(ValueError):
            img.imported(0x1000)
if __name__ == '__main__':
    unittest.main()
