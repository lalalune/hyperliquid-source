import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import zstd_stream_methods115 as packet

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


class FrameChecksumTests(unittest.TestCase):
    def test_descriptor_without_checksum_flag(self):
        # Magic + descriptor 0x00: no content checksum. The old
        # code read frame[1] == 0xb5, whose 0x04 bit is always set.
        self.assertFalse(packet.frame_has_checksum(
            b"\x28\xb5\x2f\xfd\x00" + bytes(8)))

    def test_descriptor_with_checksum_flag(self):
        self.assertTrue(packet.frame_has_checksum(
            b"\x28\xb5\x2f\xfd\x04" + bytes(8)))

    def test_non_frame_rejected(self):
        self.assertFalse(packet.frame_has_checksum(b"\x00\x04"))
        self.assertFalse(packet.frame_has_checksum(b""))

if __name__ == '__main__':
    unittest.main()
