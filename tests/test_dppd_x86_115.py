import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)
def bits(v): return struct.unpack("<Q", struct.pack("<d", v))[0]

class DppdTests(unittest.TestCase):
    # Host-CPU verified with a=(3.0,2.0), b=(5.0,7.0): products 14 and 15.
    # imm[5:4] selects products, imm[1:0] masks destination lanes.
    def run_imm(self, imm):
        m = x86_115.Machine(None)
        m.xmm[0] = bits(2.0) | bits(3.0) << 64
        m.xmm[1] = bits(7.0) | bits(5.0) << 64
        m.step(dec([0x66,0x0F,0x3A,0x41,0xC1,imm]))
        return m.xmm[0] & x86_115.MASK[8], m.xmm[0] >> 64
    def test_select_and_mask(self):
        for imm, want in [(0x00,(0.0,0.0)),(0x11,(14.0,0.0)),(0x22,(0.0,15.0)),
                          (0x31,(29.0,0.0)),(0x32,(0.0,29.0)),(0x13,(14.0,14.0)),
                          (0x23,(15.0,15.0)),(0x33,(29.0,29.0)),(0xFF,(29.0,29.0))]:
            self.assertEqual(self.run_imm(imm), (bits(want[0]), bits(want[1])), hex(imm))
    def test_memory_source_and_wrong_prefix(self):
        m = x86_115.Machine(None)
        m.xmm[0] = bits(2.0) | bits(3.0) << 64
        m.memory.put_bytes(x86_115.HEAP_BASE, struct.pack("<dd", 7.0, 5.0))
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.step(dec([0x66,0x0F,0x3A,0x41,0x00,0x33]))
        self.assertEqual(m.xmm[0], bits(29.0) | bits(29.0) << 64)
        for raw in ([0x0F,0x3A,0x41,0xC1,0x33],[0xF2,0x0F,0x3A,0x41,0xC1,0x33],
                    [0xF3,0x0F,0x3A,0x41,0xC1,0x33]):
            with self.assertRaises(x86_115.EvidenceError): dec(raw)
if __name__ == "__main__": unittest.main()
