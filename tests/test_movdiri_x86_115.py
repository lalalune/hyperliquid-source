import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)

class MovdiriTests(unittest.TestCase):
    """MOVDIRI (0F 38 F9) was undecodable; MOVNTI/MOVBE do not cover it."""
    def test_store32(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.regs[x86_115.RCX] = 0x1122334455667788
        m.memory.put_bytes(x86_115.HEAP_BASE, b"\xAA" * 8)
        m.step(decode(bytes([0x0F, 0x38, 0xF9, 0x08])))  # movdiri [rax], ecx
        self.assertEqual(m.memory.bytes_at(x86_115.HEAP_BASE, 8),
                         bytes.fromhex("88776655") + b"\xAA" * 4)
    def test_store64_rex_w(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.regs[x86_115.RCX] = 0x1122334455667788
        m.step(decode(bytes([0x48, 0x0F, 0x38, 0xF9, 0x08])))  # movdiri [rax], rcx
        self.assertEqual(m.memory.bytes_at(x86_115.HEAP_BASE, 8),
                         (0x1122334455667788).to_bytes(8, "little"))
    def test_register_destination_refused(self):
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0x0F, 0x38, 0xF9, 0xC8]))  # mod=3 is #UD
if __name__ == "__main__": unittest.main()
