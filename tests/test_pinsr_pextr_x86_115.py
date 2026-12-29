import pathlib, struct, sys, unittest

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


class PinsrPextrTests(unittest.TestCase):
    def test_decode_forms(self):
        cases = (([0x66, 0x0F, 0x3A, 0x20, 0xC8, 0x03], "pinsrb", 1),
                 ([0x66, 0x0F, 0x3A, 0x14, 0xC8, 0x03], "pextrb", 1),
                 ([0x66, 0x0F, 0x3A, 0x22, 0xC8, 0x02], "pinsrd", 4),
                 ([0x66, 0x48, 0x0F, 0x3A, 0x22, 0xC8, 0x01], "pinsrq", 8),
                 ([0x66, 0x0F, 0x3A, 0x16, 0xC8, 0x02], "pextrd", 4),
                 ([0x66, 0x48, 0x0F, 0x3A, 0x16, 0xC8, 0x01], "pextrq", 8),
                 ([0x66, 0x0F, 0x3A, 0x17, 0xC8, 0x02], "extractps", 4))
        for raw, op, width in cases:
            row = dec(raw)
            self.assertEqual((row.op, row.size, row.width), (op, len(raw), width), raw)

    def test_step(self):
        m = x86_115.Machine(None)
        m.xmm[1] = 0
        m.regs[RAX] = 0x1AB
        m.step(dec([0x66, 0x0F, 0x3A, 0x20, 0xC8, 0x03]))  # pinsrb xmm1, eax, 3
        self.assertEqual(m.xmm[1], 0xAB000000)
        m.regs[RAX] = 0xFFFFFFFFFFFFFFFF
        m.step(dec([0x66, 0x0F, 0x3A, 0x14, 0xC8, 0x03]))  # pextrb eax, xmm1, 3
        self.assertEqual(m.regs[RAX], 0xAB)                # zero-extends
        m.regs[RBX] = 0x11223344
        m.step(dec([0x66, 0x0F, 0x3A, 0x22, 0xCB, 0x02]))  # pinsrd xmm1, ebx, 2
        self.assertEqual(m.xmm[1], 0x000000001122334400000000AB000000)
        m.step(dec([0x66, 0x0F, 0x3A, 0x17, 0xC8, 0x02]))  # extractps eax, xmm1, 2
        self.assertEqual(m.regs[RAX], 0x11223344)
        m.regs[RBX] = 0x0123456789ABCDEF
        m.step(dec([0x66, 0x48, 0x0F, 0x3A, 0x22, 0xCB, 0x01]))  # pinsrq xmm1, rbx, 1
        self.assertEqual(m.xmm[1], 0x0123456789ABCDEF00000000AB000000)
        m.step(dec([0x66, 0x48, 0x0F, 0x3A, 0x16, 0xC8, 0x01]))  # pextrq rax, xmm1, 1
        self.assertEqual(m.regs[RAX], 0x0123456789ABCDEF)
        # Memory forms: pextrb stores one byte, pinsrb loads one byte.
        m.regs[RAX] = HEAP
        m.memory.write(HEAP, 8, 0xFFFFFFFFFFFFFFFF)
        m.step(dec([0x66, 0x0F, 0x3A, 0x14, 0x08, 0x03]))  # pextrb [rax], xmm1, 3
        self.assertEqual(m.memory.read(HEAP, 8), 0xFFFFFFFFFFFFFFAB)
        m.memory.write(HEAP, 1, 0x5A)
        m.step(dec([0x66, 0x0F, 0x3A, 0x20, 0x08, 0x00]))  # pinsrb xmm1, [rax], 0
        self.assertEqual(m.xmm[1] & 0xFF, 0x5A)

    def test_refusals(self):
        for raw in ([0x0F, 0x3A, 0x20, 0xC8, 0x03], [0xF3, 0x0F, 0x3A, 0x20, 0xC8, 0x03]):
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
