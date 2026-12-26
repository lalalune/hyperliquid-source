import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import vaults_transfer_wrappers_115 as packet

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


class ImageRelocationTests(unittest.TestCase):
    def _image(self, blob, typ=4):
        img = object.__new__(packet.Image)
        img.blob = blob + bytes(64)
        img.named = {".rela.dyn": {"type": typ, "offset": 0, "size": len(blob)}}
        return img

    def test_non_rela_section_type_raises(self):
        with self.assertRaises(packet.EvidenceError):
            list(self._image(struct.pack("<QQq", 0x3000, (5 << 32) | 8, 0x4000), typ=1).relocations())

    def test_partial_entry_raises(self):
        with self.assertRaises(packet.EvidenceError):
            list(self._image(struct.pack("<QQq", 0x3000, (5 << 32) | 8, 0x4000) + b"12345678").relocations())

    def test_valid_rela_still_works(self):
        self.assertEqual(list(self._image(struct.pack("<QQq", 0x3000, (5 << 32) | 8, 0x4000)).relocations()),
                         [(0x3000, 8, 0x4000, 5)])

if __name__ == '__main__':
    unittest.main()
