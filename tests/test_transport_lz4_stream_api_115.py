import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import transport_lz4_stream_api_115 as packet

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


class PltNamesTests(unittest.TestCase):
    def _image(self, rela_type=4, rela_blob=None):
        if rela_blob is None:
            rela_blob = struct.pack("<QQq", 0x3000, (1 << 32) | 7, 0)
        secs = [
            {"name": ".rela.plt", "type": rela_type, "address": 0x2000,
              "offset": 0, "size": len(rela_blob), "flags": 2},
            {"name": ".dynsym", "type": 11, "address": 0x2100,
              "offset": 64, "size": 48, "flags": 2},
            {"name": ".dynstr", "type": 3, "address": 0x2200,
              "offset": 128, "size": 6, "flags": 2},
            {"name": ".plt", "type": 1, "address": 0x1000,
              "offset": 192, "size": 16, "flags": 6},
        ]
        data = bytearray(256)
        data[0:len(rela_blob)] = rela_blob
        struct.pack_into("<I", data, 64 + 24, 1)  # dynsym[1].st_name
        data[128:134] = b"\0puts\0"
        data[192:198] = b"\xff\x25" + struct.pack("<i", 0x3000 - 0x1006)
        img = object.__new__(packet.Image)
        img.data = bytes(data)
        img.secs = secs
        return img

    def test_non_rela_section_type_raises(self):
        with self.assertRaises(Exception):
            self._image(rela_type=1)._plt_names()

    def test_partial_entry_raises(self):
        blob = struct.pack("<QQq", 0x3000, (1 << 32) | 7, 0) + b"12345678"
        with self.assertRaises(Exception):
            self._image(rela_blob=blob)._plt_names()

    def test_valid_plt_names_still_work(self):
        self.assertEqual(self._image()._plt_names(), {0x1000: "puts"})

if __name__ == '__main__':
    unittest.main()
