import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)

class ClzeroTests(unittest.TestCase):
    """CLZERO (0F 01 FC) was undecodable; the 0F 01 group was unhandled."""
    def test_zeroes_aligned_64_byte_line(self):
        m = x86_115.Machine(None)
        base = x86_115.HEAP_BASE
        m.memory.put_bytes(base, b"\xAA" * 128)
        m.regs[x86_115.RAX] = base + 13  # any offset in the line
        m.step(decode(bytes([0x0F, 0x01, 0xFC])))
        self.assertEqual(m.memory.bytes_at(base, 128), bytes(64) + b"\xAA" * 64)
    def test_second_line_and_rax_preserved(self):
        m = x86_115.Machine(None)
        base = x86_115.HEAP_BASE
        m.memory.put_bytes(base, b"\xBB" * 128)
        m.regs[x86_115.RAX] = base + 127
        m.step(decode(bytes([0x0F, 0x01, 0xFC])))
        self.assertEqual(m.memory.bytes_at(base, 128), b"\xBB" * 64 + bytes(64))
        self.assertEqual(m.regs[x86_115.RAX], base + 127)
    def test_other_0f01_forms_stay_undecodable(self):
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0x0F, 0x01, 0xF8]))  # swapgs is not modeled
if __name__ == "__main__": unittest.main()
