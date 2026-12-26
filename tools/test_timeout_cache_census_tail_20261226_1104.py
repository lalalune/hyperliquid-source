import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import timeout_cache_object_static as m

BASE, TARGET = 0x1000, 0x2000

def secs(blob):
    return {".text": {"addr": BASE, "offset": 0, "size": len(blob)}}

class CensusTail(unittest.TestCase):
    def test_rel32_call_in_final_five_bytes(self):
        blob = bytearray(0x20)
        off = len(blob) - 5
        blob[off] = 0xE8
        struct.pack_into("<i", blob, off + 1, TARGET - (BASE + off + 5))
        found = m.rel32_census(bytes(blob), secs(blob), [TARGET])
        self.assertEqual(found, {TARGET: [(BASE + off, "call")]})
    def test_rip_disp_in_final_four_bytes(self):
        blob = bytearray(0x20)
        off = len(blob) - 4
        struct.pack_into("<i", blob, off, TARGET - (BASE + off + 4))
        out = m.rip_census(bytes(blob), secs(blob),
                           [(BASE, BASE + len(blob))], {"slot": TARGET})
        self.assertEqual(out, {"slot": [{"disp_end": hex(BASE + len(blob)),
                                         "in_body": hex(BASE)}]})

if __name__ == "__main__":
    unittest.main()
