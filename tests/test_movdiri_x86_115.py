import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class MovdiriTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RAX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE, bytes([0xAA] * 16))
        return m

    def test_store_dword_only(self):
        m = self.machine()
        m.regs[x86_115.RBX] = 0x1122334455667788
        m.step(dec([0x0F, 0x38, 0xF9, 0x18]))  # movdiri [rax], ebx
        self.assertEqual(m.memory.bytes_at(x86_115.HEAP_BASE, 8),
                         bytes.fromhex("88776655aaaaaaaa"))

    def test_store_qword(self):
        m = self.machine()
        m.regs[x86_115.RBX] = 0x1122334455667788
        m.step(dec([0x48, 0x0F, 0x38, 0xF9, 0x18]))  # movdiri [rax], rbx
        self.assertEqual(m.memory.bytes_at(x86_115.HEAP_BASE, 8),
                         bytes.fromhex("8877665544332211"))

    def test_register_destination_and_wrong_prefix_refused(self):
        for raw in ([0x0F, 0x38, 0xF9, 0xC3],          # mod=11: no register form
                    [0x66, 0x0F, 0x38, 0xF9, 0x18],    # no 16-bit form
                    [0xF2, 0x0F, 0x38, 0xF9, 0x18],
                    [0xF3, 0x0F, 0x38, 0xF9, 0x18]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
