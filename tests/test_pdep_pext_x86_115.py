import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def dec(raw):
    return x86_115.decode(window(raw), 0)


RAX, RCX, RDX, RBX, RSP = 0, 1, 2, 3, 4
HEAP = x86_115.HEAP_BASE


class PdepPextTests(unittest.TestCase):
    def test_decode_forms(self):
        cases = (
            ([0xC4, 0xE2, 0xE3, 0xF5, 0xC1], "pdep", 5, 8),      # pdep rax, rbx, rcx
            ([0xC4, 0xE2, 0x63, 0xF5, 0xC1], "pdep", 5, 4),      # pdep eax, ebx, ecx
            ([0xC4, 0xE2, 0xE2, 0xF5, 0xC1], "pext", 5, 8),      # pext rax, rbx, rcx
            ([0xC4, 0xE2, 0x62, 0xF5, 0x01], "pext", 5, 4),      # pext eax, ebx, [rcx]
        )
        for raw, op, size, width in cases:
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.width), (op, size, width), raw)

    def test_step_host_values(self):
        m = x86_115.Machine(None)
        m.regs[RBX] = 0x1234
        m.regs[RCX] = 0x0F0F0F0F
        m.cf = True
        m.step(dec([0xC4, 0xE2, 0xE3, 0xF5, 0xC1]))              # pdep rax, rbx, rcx
        self.assertEqual(m.regs[RAX], 0x01020304)
        m.regs[RBX] = 0x12345678
        m.step(dec([0xC4, 0xE2, 0xE2, 0xF5, 0xC1]))              # pext rax, rbx, rcx
        self.assertEqual(m.regs[RAX], 0x2468)
        self.assertTrue(m.cf)                                    # flags untouched
        # 32-bit form zero-extends the destination.
        m.regs[RAX] = 0xFFFFFFFFFFFFFFFF
        m.regs[RBX] = 0x1234
        m.step(dec([0xC4, 0xE2, 0x63, 0xF5, 0xC1]))              # pdep eax, ebx, ecx
        self.assertEqual(m.regs[RAX], 0x01020304)
        # Memory mask and an aliased destination/source.
        m.memory.write(HEAP, 4, 0x0F0F0F0F)
        m.regs[RCX] = HEAP
        m.regs[RBX] = 0x12345678
        m.step(dec([0xC4, 0xE2, 0x62, 0xF5, 0x01]))              # pext eax, ebx, [rcx]
        self.assertEqual(m.regs[RAX], 0x2468)
        m.regs[RBX] = 0x1234
        m.regs[RCX] = 0x0F0F0F0F
        m.step(dec([0xC4, 0xE2, 0xE3, 0xF5, 0xD9]))              # pdep rbx, rbx, rcx
        self.assertEqual(m.regs[RBX], 0x01020304)

        # Extended registers through the inverted VEX R/B bits.
        m.regs[9] = 0x1234
        m.regs[10] = 0x0F0F0F0F
        m.step(dec([0xC4, 0x42, 0xB3, 0xF5, 0xC2]))              # pdep r8, r9, r10
        self.assertEqual(m.regs[8], 0x01020304)

    def test_refusals(self):
        for raw in ([0xC4, 0xE2, 0xE7, 0xF5, 0xC1],              # L=1
                    [0xC4, 0xE1, 0xE3, 0xF5, 0xC1],              # m-mmmm=1
                    [0x66, 0xC4, 0xE2, 0xE3, 0xF5, 0xC1]):       # legacy prefix
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
