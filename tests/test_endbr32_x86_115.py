import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)

class Endbr32Tests(unittest.TestCase):
    """ENDBR32 (F3 0F 1E FB) was undecodable in the shared tool.

    ENDBR64 (F3 0F 1E FA) already decodes as a nop, but the ENDBR32
    landing-pad form fell through: the 0F 19-1E hint-nop branch excludes
    the F3-prefixed 0F 1E forms, so an evidence path containing endbr32
    halted the interpreter. Like ENDBR64, it changes no modeled state
    (registers, flags, xmm) in this interpreter.
    """
    def test_endbr32_decodes_and_steps_as_nop(self):
        m = x86_115.Machine(None)
        m.regs = list(range(16))
        m.xmm = [0x0123456789ABCDEFFEDCBA9876543210 + i for i in range(16)]
        row = decode(bytes([0xF3, 0x0F, 0x1E, 0xFB]))
        self.assertEqual(row.size, 4)
        self.assertEqual(m.step(row), row.next)
        self.assertEqual(m.regs, list(range(16)))
        self.assertEqual(m.xmm, [0x0123456789ABCDEFFEDCBA9876543210 + i for i in range(16)])
    def test_endbr64_still_decodes(self):
        row = decode(bytes([0xF3, 0x0F, 0x1E, 0xFA]))
        self.assertEqual(row.size, 4)
    def test_other_f3_0f1e_forms_refused(self):
        # RDSSPQ rax (F3 48 0F 1E C8) is a shadow-stack read, not a
        # landing pad; it stays undecodable rather than guessed at.
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0xF3, 0x48, 0x0F, 0x1E, 0xC8]))
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0xF3, 0x0F, 0x1E, 0xFC]))
if __name__ == "__main__":
    unittest.main()
