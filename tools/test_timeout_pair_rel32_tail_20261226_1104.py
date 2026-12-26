import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import timeout_pair_writers_static as m

BASE, TARGET = 0x1000, 0x2000

def run(raw):
    old = m.sections
    m.sections = lambda data: [{"name": ".text", "address": BASE,
                                "offset": 0, "size": len(raw)}]
    try:
        return m.rel32_census(raw, {"gate": TARGET}, {BASE: BASE + len(raw)})
    finally:
        m.sections = old

class CensusTail(unittest.TestCase):
    def test_call_in_final_five_bytes(self):
        raw = bytearray(0x20)
        off = len(raw) - 5
        raw[off] = 0xE8
        struct.pack_into("<i", raw, off + 1, TARGET - (BASE + off + 5))
        out = run(bytes(raw))
        self.assertEqual(out["gate"], [{"site": hex(BASE + off), "kind": "call",
                                       "in_body": hex(BASE)}])
    def test_earlier_jump_still_found(self):
        raw = bytearray(0x20)
        raw[0] = 0xE9
        struct.pack_into("<i", raw, 1, TARGET - (BASE + 5))
        out = run(bytes(raw))
        self.assertEqual(out["gate"], [{"site": hex(BASE), "kind": "jmp",
                                       "in_body": hex(BASE)}])

if __name__ == "__main__":
    unittest.main()
