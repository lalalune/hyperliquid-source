import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115

HEAP = x86_115.HEAP_BASE


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


def run(raw, regs=None):
    m = x86_115.Machine(None)
    for i, v in (regs or {}).items():
        m.regs[i] = v
    m.step(dec(raw))
    return m


class WrussTests(unittest.TestCase):
    def test_decode(self):
        # wrussd eax, [rbx] = 66 0f 38 f5 03
        row = dec([0x66, 0x0F, 0x38, 0xF5, 0x03])
        self.assertEqual((row.op, row.size, row.width), ("wrussd", 5, 4))
        self.assertEqual(row.b, ("r", 0))
        # wrussq rax, [rbx] = 66 48 0f 38 f5 03
        row = dec([0x66, 0x48, 0x0F, 0x38, 0xF5, 0x03])
        self.assertEqual((row.op, row.size, row.width), ("wrussq", 6, 8))

    def test_step_dword(self):
        m = run([0x66, 0x0F, 0x38, 0xF5, 0x03],
                {0: 0x1122334455667788, 3: HEAP})
        self.assertEqual(m.memory.read(HEAP, 4), 0x55667788)
        self.assertEqual(m.memory.read(HEAP + 4, 4), 0)

    def test_step_qword(self):
        m = run([0x66, 0x48, 0x0F, 0x38, 0xF5, 0x03],
                {0: 0x1122334455667788, 3: HEAP})
        self.assertEqual(m.memory.read(HEAP, 8), 0x1122334455667788)

    def test_other_forms_rejected(self):
        # No 66, F3 prefix, register destination, and opcode F6
        # (WRSSD, a separate candidate) are not WRUSS here.
        for raw in ([0x0F, 0x38, 0xF5, 0x03],
                    [0xF3, 0x66, 0x0F, 0x38, 0xF5, 0x03],
                    [0x66, 0x0F, 0x38, 0xF5, 0xC3],
                    [0x66, 0x0F, 0x38, 0xF6, 0x03]):
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
