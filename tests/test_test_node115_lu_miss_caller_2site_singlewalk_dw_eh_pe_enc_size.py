import importlib.util
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tools')]
_spec = importlib.util.spec_from_file_location('test_node115_lu_miss_caller_2site_singlewalk_dw_eh_pe_enc_size', ROOT / 'tools' / 'test_node115_lu_miss_caller_2site_singlewalk_dw_eh_pe_enc_size.py')
packet = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(packet)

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


class ExactEncSizeTests(unittest.TestCase):
    def _run_case(self, table):
        orig = packet.m.ENC_SIZE
        packet.m.ENC_SIZE = table
        try:
            case = packet.TestDwEhPeEncSize(
                "test_dw_eh_pe_fixed_width_sizes_match_lsb_spec")
            case.test_dw_eh_pe_fixed_width_sizes_match_lsb_spec()
        finally:
            packet.m.ENC_SIZE = orig

    def test_exact_table_accepted(self):
        self._run_case({0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8,
                        0x0A: 2, 0x0B: 4, 0x0C: 8})

    def test_reserved_encoding_entry_rejected(self):
        # An ENC_SIZE entry for a reserved format (0x05) would make
        # parse_eh_frame consume a fixed width for it instead of
        # rejecting it; the old subset check never noticed.
        with self.assertRaises(AssertionError):
            self._run_case({0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8,
                            0x05: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8})

if __name__ == '__main__':
    unittest.main()
