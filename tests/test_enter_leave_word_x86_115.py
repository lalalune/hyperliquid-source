import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115

RSP, RBP = 4, 5


def decode(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class EnterLeaveWordTests(unittest.TestCase):
    def machine(self, rsp, rbp):
        m = x86_115.Machine(None)
        m.regs[RSP], m.regs[RBP] = rsp, rbp
        return m

    def test_enterw_pushes_bp_word_and_keeps_upper_rbp(self):
        top = x86_115.STACK_TOP - 0x100
        m = self.machine(top, 0x1122334455667788)
        row = decode([0x66, 0xC8, 0x10, 0x00, 0x00])
        self.assertEqual((row.op, row.width), ("enter", 2))
        m.step(row)
        self.assertEqual(m.memory.read(top - 2, 2), 0x7788)
        self.assertEqual(m.regs[RBP], 0x1122334455660000 | ((top - 2) & 0xFFFF))
        self.assertEqual(m.regs[RSP], top - 2 - 0x10)

    def test_leavew_pops_bp_word_and_keeps_upper_rbp(self):
        frame = x86_115.STACK_TOP - 0x80
        m = self.machine(0x1122334455667788, frame)
        m.memory.write(frame, 2, 0x99AA)
        row = decode([0x66, 0xC9])
        self.assertEqual((row.op, row.width), ("leave", 2))
        m.step(row)
        self.assertEqual(m.regs[RSP], frame + 2)
        self.assertEqual(m.regs[RBP], (frame & ~0xFFFF) | 0x99AA)

    def test_plain_and_rex_w_forms_keep_64_bit_frame(self):
        top = x86_115.STACK_TOP - 0x100
        for raw in ([0xC8, 0x10, 0x00, 0x00], [0x66, 0x48, 0xC8, 0x10, 0x00, 0x00]):
            m = self.machine(top, 0x1111)
            row = decode(raw)
            self.assertEqual(row.width, 8, raw)
            m.step(row)
            self.assertEqual(m.memory.read(top - 8, 8), 0x1111)
            self.assertEqual(m.regs[RBP], top - 8)
            self.assertEqual(m.regs[RSP], top - 8 - 0x10)
        for raw in ([0xC9], [0x66, 0x48, 0xC9]):
            frame = x86_115.STACK_TOP - 0x80
            m = self.machine(0, frame)
            m.memory.write(frame, 8, 0x1122334455667788)
            row = decode(raw)
            self.assertEqual(row.width, 8, raw)
            m.step(row)
            self.assertEqual(m.regs[RSP], frame + 8)
            self.assertEqual(m.regs[RBP], 0x1122334455667788)


if __name__ == "__main__":
    unittest.main()
