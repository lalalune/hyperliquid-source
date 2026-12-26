import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import time_context_writers_static as m

BASE = 0x5CE0000

def run(blob, rows):
    old_sections, old_disasm = m.sections, m.disasm_rows
    m.sections = lambda data: [{"name": ".text", "address": BASE,
                                "offset": 0, "size": len(blob)}]
    m.disasm_rows = lambda data, start, end: rows
    try:
        return m.byte_lock_census(blob, [(BASE, BASE + len(blob))])
    finally:
        m.sections, m.disasm_rows = old_sections, old_disasm

class CensusTail(unittest.TestCase):
    def test_cmpxchg_in_final_six_bytes(self):
        blob = bytearray(0x20)
        off = len(blob) - 6
        blob[off:] = bytes([0xF0, 0x48, 0x0F, 0xB0, 0x40, 0x50])
        out = run(bytes(blob), {BASE + off: (6, "lock cmpxchg %al,0x50(%rax)")})
        self.assertEqual(out["cmpxchg"], [hex(BASE + off)])
    def test_xchg_in_final_three_bytes(self):
        blob = bytearray(0x20)
        off = len(blob) - 3
        blob[off:] = bytes([0x86, 0x40, 0x50])
        out = run(bytes(blob), {BASE + off: (3, "xchg %al,0x50(%rax)")})
        self.assertEqual(out["xchg"], [hex(BASE + off)])
    def test_truncated_tail_is_not_a_hit(self):
        blob = bytearray(0x20)
        blob[-5:] = bytes([0xF0, 0x48, 0x0F, 0xB0, 0x40])
        out = run(bytes(blob), {})
        self.assertEqual(out, {"cmpxchg": [], "xchg": []})

if __name__ == "__main__":
    unittest.main()
