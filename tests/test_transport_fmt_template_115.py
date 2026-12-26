import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]

import transport_fmt_template_115 as packet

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


class CallSitesTailTests(unittest.TestCase):
    def _binary(self, text):
        class Img:
            def section(self, name):
                return 0x1000, 0, len(text)
        class Binary:
            pass
        binary = Binary()
        binary.img = Img()
        binary.data = text
        binary.fde_map = {0x1000: 0x1000 + len(text)}
        return binary

    def test_truncated_final_ff15_ignored(self):
        text = b"\x90\xff\x15\x01\x02"
        self.assertEqual(packet.call_sites(self._binary(text)), [])

    def test_complete_call_at_text_end_counted(self):
        slot = packet.SLOT_FMT
        text = b"\xff\x15" + struct.pack("<i", slot - 0x1006)
        rows = packet.call_sites(self._binary(text))
        self.assertEqual([r[0] for r in rows], [0x1000])

if __name__ == '__main__':
    unittest.main()
