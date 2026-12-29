import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)
def bits(v): return struct.unpack("<Q", struct.pack("<d", v))[0]

class MovntScalarTests(unittest.TestCase):
    def test_stores_low_lane_only(self):
        # Host-CPU verified values 1.5f / 2.5, neighbouring bytes untouched.
        m = x86_115.Machine(None)
        dst = x86_115.HEAP_BASE
        m.memory.put_bytes(dst, bytes([0xAA]) * 16)
        m.regs[x86_115.RAX] = dst
        m.xmm[1] = 0x3FC00000 | 0xDEADBEEF << 32 | 0x1234 << 96
        m.step(dec([0xF3,0x0F,0x2B,0x08]))  # movntss [rax], xmm1
        self.assertEqual(m.memory.bytes_at(dst, 4), struct.pack("<f", 1.5))
        self.assertEqual(m.memory.bytes_at(dst + 4, 12), bytes([0xAA]) * 12)
        m.xmm[1] = bits(2.5) | 0xDEAD << 96
        m.step(dec([0xF2,0x0F,0x2B,0x08]))  # movntsd [rax], xmm1
        self.assertEqual(m.memory.bytes_at(dst, 8), struct.pack("<d", 2.5))
        self.assertEqual(m.memory.bytes_at(dst + 8, 8), bytes([0xAA]) * 8)
    def test_register_destination_and_wrong_prefix_refused(self):
        for raw in ([0xF3,0x0F,0x2B,0xC8],[0xF2,0x0F,0x2B,0xC8],
                    [0x0F,0x2B,0x08],[0x66,0x0F,0x2B,0x08]):
            with self.assertRaises(x86_115.EvidenceError): dec(raw)
if __name__ == "__main__": unittest.main()
