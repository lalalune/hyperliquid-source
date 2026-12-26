import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)
def lanes(values, size): return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i) for i, v in enumerate(values))

class PsignTests(unittest.TestCase):
    """PSIGNB/W/D (66 0F38 08/09/0A) were undecodable in the shared tool."""
    def run_psign(self, opcode, dest, src, size):
        m = x86_115.Machine(None)
        m.xmm[1], m.xmm[2] = lanes(dest, size), lanes(src, size)
        m.step(decode(bytes([0x66, 0x0F, 0x38, opcode, 0xCA])))  # psign xmm1, xmm2
        return m.xmm[1]
    def test_psignb(self):
        # sign(src): negative negates, zero zeroes, positive keeps; -(-128) wraps.
        got = self.run_psign(0x08, [5, -5, 7, -128] + [1] * 12,
                             [-1, -1, 0, -3] + [1] * 12, 1)
        self.assertEqual(got, lanes([-5, 5, 0, -128] + [1] * 12, 1))
    def test_psignw(self):
        got = self.run_psign(0x09, [100, -200, 300, -32768, 1, 2, 3, 4],
                             [1, 1, -1, -1, 0, -5, 5, 0], 2)
        self.assertEqual(got, lanes([100, -200, -300, -32768, 0, -2, 3, 0], 2))
    def test_psignd_memory_source(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.xmm[1] = lanes([10, -20, 30, -40], 4)
        m.memory.put_bytes(x86_115.HEAP_BASE,
                           lanes([-1, -1, 0, 1], 4).to_bytes(16, "little"))
        m.step(decode(bytes([0x66, 0x0F, 0x38, 0x0A, 0x08])))  # psignd xmm1, [rax]
        self.assertEqual(m.xmm[1], lanes([-10, 20, 0, -40], 4))
    def test_mmx_form_refused(self):
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0x0F, 0x38, 0x08, 0xCA]))  # no 66 is the MMX form
if __name__ == "__main__": unittest.main()
