import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)

class PauseTests(unittest.TestCase):
    """PAUSE (F3 90) decoded as a plain nop, losing the spin-wait hint."""
    def test_pause_decodes_as_pause(self):
        row = decode(bytes([0xF3, 0x90]))
        self.assertEqual((row.op, row.size), ("pause", 2))
    def test_pause_preserves_state_and_flags(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x1122334455667788
        m.cf, m.zf = True, False
        m.step(decode(bytes([0xF3, 0x90])))
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334455667788)
        self.assertEqual((m.cf, m.zf), (True, False))
    def test_plain_nop_and_xchg_unchanged(self):
        self.assertEqual(decode(bytes([0x90])).op, "nop")
        row = decode(bytes([0x49, 0x90]))  # xchg r8, rax
        self.assertEqual(row.op, "xchg")
if __name__ == "__main__": unittest.main()
