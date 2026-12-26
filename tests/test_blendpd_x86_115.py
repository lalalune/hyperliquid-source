import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)

class BlendpdTests(unittest.TestCase):
    """BLENDPD (66 0F3A 0D) was undecodable in the shared tool."""
    def run_blend(self, dest, src, imm):
        m = x86_115.Machine(None)
        m.xmm[1], m.xmm[2] = dest, src
        m.step(decode(bytes([0x66, 0x0F, 0x3A, 0x0D, 0xCA, imm])))  # blendpd xmm1, xmm2, imm
        return m.xmm[1]
    def test_lane_select(self):
        dest, src = 0x1111111111111111 | 0x2222222222222222 << 64, 0x3333333333333333 | 0x4444444444444444 << 64
        # imm[0] picks the low qword source, imm[1] the high qword source.
        self.assertEqual(self.run_blend(dest, src, 0b00), dest)
        self.assertEqual(self.run_blend(dest, src, 0b01), 0x3333333333333333 | 0x2222222222222222 << 64)
        self.assertEqual(self.run_blend(dest, src, 0b10), 0x1111111111111111 | 0x4444444444444444 << 64)
        self.assertEqual(self.run_blend(dest, src, 0b11), src)
    def test_memory_source(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.xmm[1] = 0xAAAAAAAAAAAAAAAA | 0xBBBBBBBBBBBBBBBB << 64
        m.memory.put_bytes(x86_115.HEAP_BASE,
                           (0xCCCCCCCCCCCCCCCC | 0xDDDDDDDDDDDDDDDD << 64).to_bytes(16, "little"))
        m.step(decode(bytes([0x66, 0x0F, 0x3A, 0x0D, 0x08, 0b10])))  # blendpd xmm1, [rax], 2
        self.assertEqual(m.xmm[1], 0xAAAAAAAAAAAAAAAA | 0xDDDDDDDDDDDDDDDD << 64)
    def test_no_66_refused(self):
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0x0F, 0x3A, 0x0D, 0xCA, 0x00]))
if __name__ == "__main__": unittest.main()
