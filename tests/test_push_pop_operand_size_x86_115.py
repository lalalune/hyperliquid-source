import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def machine():
    m = x86_115.Machine(None)
    m.regs[x86_115.RSP] = x86_115.STACK_TOP - 0x100
    return m


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


TOP = x86_115.STACK_TOP - 0x100


class PushPopOperandSizeTests(unittest.TestCase):
    def test_decode_stack_widths(self):
        # 64-bit by default, 16-bit with 66, REX.W wins over 66;
        # no 32-bit stack form exists in 64-bit mode.
        for raw, op, width, size in (
                ([0x50], "push", 8, 1), ([0x66, 0x50], "push", 2, 2),
                ([0x66, 0x41, 0x50], "push", 2, 3),
                ([0x66, 0x48, 0x50], "push", 8, 3),
                ([0x58], "pop", 8, 1), ([0x66, 0x58], "pop", 2, 2),
                ([0x66, 0x48, 0x58], "pop", 8, 3),
                ([0xFF, 0x30], "pushm", 8, 2),
                ([0x66, 0xFF, 0x30], "pushm", 2, 3),
                ([0x66, 0x48, 0xFF, 0x30], "pushm", 8, 4),
                ([0x8F, 0x00], "popm", 8, 2),
                ([0x66, 0x8F, 0x00], "popm", 2, 3),
                ([0x6A, 0x05], "pushi", 8, 2),
                ([0x66, 0x6A, 0x05], "pushi", 2, 3),
                ([0x68, 1, 2, 3, 4], "pushi", 8, 5),
                ([0x66, 0x68, 1, 2], "pushi", 2, 4),
                ([0x66, 0x48, 0x68, 1, 2, 3, 4], "pushi", 8, 7)):
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.width, row.size),
                             (op, width, size), raw)

    def test_push_pop_r16_moves_rsp_by_two(self):
        m = machine()
        m.regs[x86_115.RAX] = 0x1122334455667788
        m.memory.write(TOP, 1, 0xA5)
        step(m, [0x66, 0x50])                    # push ax
        self.assertEqual(m.regs[x86_115.RSP], TOP - 2)
        self.assertEqual(m.memory.read(TOP - 2, 2), 0x7788)
        self.assertEqual(m.memory.read(TOP, 1), 0xA5)  # untouched above
        m.regs[x86_115.RCX] = 0xAABBCCDDEEFF0000
        step(m, [0x66, 0x59])                    # pop cx
        self.assertEqual(m.regs[x86_115.RSP], TOP)
        # Upper bits of RCX are preserved by a 16-bit pop.
        self.assertEqual(m.regs[x86_115.RCX], 0xAABBCCDDEEFF7788)

    def test_rex_w_wins_over_66(self):
        m = machine()
        m.regs[x86_115.RAX] = 0x1122334455667788
        step(m, [0x66, 0x48, 0x50])              # push rax
        self.assertEqual(m.regs[x86_115.RSP], TOP - 8)
        self.assertEqual(m.memory.read(TOP - 8, 8), 0x1122334455667788)
        m.regs[x86_115.RAX] = 0
        step(m, [0x66, 0x48, 0x58])              # pop rax
        self.assertEqual(m.regs[x86_115.RSP], TOP)
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334455667788)

    def test_push_sp_pushes_pre_decrement_value(self):
        m = machine()
        step(m, [0x66, 0x54])                    # push sp
        self.assertEqual(m.regs[x86_115.RSP], TOP - 2)
        self.assertEqual(m.memory.read(TOP - 2, 2), TOP & 0xFFFF)
        step(m, [0x54])                          # push rsp
        self.assertEqual(m.regs[x86_115.RSP], TOP - 10)
        self.assertEqual(m.memory.read(TOP - 10, 8), TOP - 2)

    def test_pop_sp_and_pop_rsp(self):
        m = machine()
        m.memory.write(TOP, 2, 0x1234)
        step(m, [0x66, 0x5C])                    # pop sp
        # The popped word wins over the +2 increment; upper bits stay.
        self.assertEqual(m.regs[x86_115.RSP], (TOP & ~0xFFFF) | 0x1234)
        m = machine()
        m.memory.write(TOP, 8, TOP - 0x80)
        step(m, [0x5C])                          # pop rsp
        self.assertEqual(m.regs[x86_115.RSP], TOP - 0x80)

    def test_push_pop_rm16(self):
        m = machine()
        m.regs[x86_115.RAX] = TOP - 0x40
        m.memory.write(TOP - 0x40, 8, 0x1122334455667788)
        step(m, [0x66, 0xFF, 0x30])              # push word [rax]
        self.assertEqual(m.regs[x86_115.RSP], TOP - 2)
        self.assertEqual(m.memory.read(TOP - 2, 2), 0x7788)
        step(m, [0x66, 0x8F, 0x00])              # pop word [rax]
        self.assertEqual(m.regs[x86_115.RSP], TOP)
        # Only the low word at the destination is overwritten.
        self.assertEqual(m.memory.read(TOP - 0x40, 8), 0x1122334455667788)
        m = machine()
        m.regs[x86_115.RAX] = TOP - 0x40
        m.memory.write(TOP - 0x40, 8, 0x1122334455667788)
        m.memory.write(TOP, 2, 0xBEEF)
        step(m, [0x66, 0x8F, 0x00])              # pop word [rax]
        self.assertEqual(m.regs[x86_115.RSP], TOP + 2)
        self.assertEqual(m.memory.read(TOP - 0x40, 8), 0x112233445566BEEF)

    def test_push_word_rsp_source_and_pop_word_rsp_dest(self):
        m = machine()
        m.memory.write(TOP, 8, 0x1122334455667788)
        step(m, [0x66, 0xFF, 0x34, 0x24])        # push word [rsp]
        self.assertEqual(m.regs[x86_115.RSP], TOP - 2)
        self.assertEqual(m.memory.read(TOP - 2, 2), 0x7788)
        m = machine()
        m.memory.write(TOP, 2, 0xBEEF)
        step(m, [0x66, 0x8F, 0x04, 0x24])        # pop word [rsp]
        # Destination is addressed after the +2 increment.
        self.assertEqual(m.regs[x86_115.RSP], TOP + 2)
        self.assertEqual(m.memory.read(TOP + 2, 2), 0xBEEF)
        self.assertEqual(m.memory.read(TOP, 2), 0xBEEF)

    def test_push_imm8_operand_size(self):
        m = machine()
        step(m, [0x66, 0x6A, 0x80])              # push word -128
        self.assertEqual(m.regs[x86_115.RSP], TOP - 2)
        self.assertEqual(m.memory.read(TOP - 2, 2), 0xFF80)
        m = machine()
        step(m, [0x6A, 0x80])                    # push -128
        self.assertEqual(m.regs[x86_115.RSP], TOP - 8)
        self.assertEqual(m.memory.read(TOP - 8, 8), (1 << 64) - 128)

    def test_push_imm_rex_w_reads_imm32(self):
        m = machine()
        step(m, [0x66, 0x48, 0x68, 0xFF, 0xFF, 0xFF, 0xFF])
        self.assertEqual(m.regs[x86_115.RSP], TOP - 8)
        self.assertEqual(m.memory.read(TOP - 8, 8), (1 << 64) - 1)
        m = machine()
        step(m, [0x66, 0x68, 0xFF, 0xFF])        # push word -1
        self.assertEqual(m.regs[x86_115.RSP], TOP - 2)
        self.assertEqual(m.memory.read(TOP - 2, 2), 0xFFFF)

    def test_default_forms_unchanged(self):
        m = machine()
        m.regs[x86_115.RBX] = 0x0123456789ABCDEF
        step(m, [0x53])                          # push rbx
        step(m, [0xFF, 0xF0])                    # push rax (poison low)
        self.assertEqual(m.regs[x86_115.RSP], TOP - 16)
        step(m, [0x8F, 0xC1])                    # pop rcx
        self.assertEqual(m.regs[x86_115.RSP], TOP - 8)
        step(m, [0x5B])                          # pop rbx
        self.assertEqual(m.regs[x86_115.RSP], TOP)
        self.assertEqual(m.regs[x86_115.RBX], 0x0123456789ABCDEF)
