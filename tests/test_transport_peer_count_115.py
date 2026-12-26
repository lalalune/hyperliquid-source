import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import transport_peer_count_115 as packet

def make_elf(secs):
    names = b"\0"; offs = []
    for s in secs:
        offs.append(len(names)); names += s[0].encode() + b"\0"
    shstr_off = len(names); names += b".shstrtab\0"
    body = bytearray(64); body[:6] = b"\x7fELF\x02\x01"; rows = []
    for s, no in zip(secs, offs):
        n, t, f, a, blob, link = s[:6]
        size = s[6] if len(s) > 6 else len(blob)
        off = len(body); body += blob; rows.append((no, t, f, a, off, size, link))
    shstr_file = len(body); body += names; shoff = len(body)
    allrows = [(0,0,0,0,0,0,0)] + rows + [(shstr_off,3,0,0,shstr_file,len(names),0)]
    for no,t,f,a,off,size,link in allrows:
        body += struct.pack("<IIQQQQIIQQ", no,t,f,a,off,size,link,0,1,0)
    struct.pack_into("<Q", body, 40, shoff)
    struct.pack_into("<HHH", body, 58, 64, len(allrows), len(allrows)-1)
    return bytes(body)


class ImageCodeTests(unittest.TestCase):
    def _image(self):
        img = object.__new__(packet.Image)
        img.blob = b"ABCDWXYZ" + bytes(64)
        img.mapped = [{"type": 1, "address": 0x1000, "offset": 0, "size": 4, "flags": 6},
                      {"type": 1, "address": 0x2000, "offset": 4, "size": 4, "flags": 6}]
        return img

    def test_code_crossing_section_end_raises(self):
        with self.assertRaises(packet.EvidenceError):
            self._image().code(0x1002, 0x1008)

    def test_reversed_range_raises(self):
        with self.assertRaises(packet.EvidenceError):
            self._image().code(0x1002, 0x1001)

    def test_code_within_section_still_works(self):
        self.assertEqual(self._image().code(0x1001, 0x1003), b"BC")

if __name__ == '__main__':
    unittest.main()
