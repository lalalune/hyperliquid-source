import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)
class FsgsbaseTests(unittest.TestCase):
    """RDFSBASE/WRFSBASE/RDGSBASE/WRGSBASE (F3 0F AE /0-/3) were undecodable."""
    def test_write_then_read_round_trip_64(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0x7F0000001000
        m.step(decode(bytes([0xF3, 0x48, 0x0F, 0xAE, 0xC8])))  # wrfsbase rax
        m.regs[x86_115.RCX] = 0
        m.step(decode(bytes([0xF3, 0x48, 0x0F, 0xAE, 0xC1])))  # rdfsbase rcx
        self.assertEqual(m.regs[x86_115.RCX], 0x7F0000001000)
        m.regs[x86_115.RDX] = 0x1234
        m.step(decode(bytes([0xF3, 0x48, 0x0F, 0xAE, 0xDA])))  # wrgsbase rdx
        m.regs[x86_115.RBX] = 0
        m.step(decode(bytes([0xF3, 0x48, 0x0F, 0xAE, 0xD3])))  # rdgsbase rbx
        self.assertEqual(m.regs[x86_115.RBX], 0x1234)
        self.assertEqual(m.fs_base, 0x7F0000001000)  # gs write does not touch fs
    def test_32bit_write_zero_extends_and_read_zero_extends(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = 0xFFFFFFFF00000001
        m.step(decode(bytes([0xF3, 0x0F, 0xAE, 0xC8])))  # wrfsbase eax
        self.assertEqual(m.fs_base, 1)
        m.fs_base = 0x7F0000001000
        m.regs[x86_115.RCX] = 0xFFFFFFFFFFFFFFFF
        m.step(decode(bytes([0xF3, 0x0F, 0xAE, 0xC1])))  # rdfsbase ecx
        self.assertEqual(m.regs[x86_115.RCX], 0x1000)
    def test_memory_form_refused(self):
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0xF3, 0x0F, 0xAE, 0x00]))  # rdfsbase [rax] is #UD
if __name__ == "__main__": unittest.main()
