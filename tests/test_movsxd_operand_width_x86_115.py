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


class MovsxdOperandWidthTests(unittest.TestCase):
    def test_decode_forms(self):
        for raw, width, size in (
                ([0x63, 0xC8], 4, 2),                # movsxd ecx, eax
                ([0x66, 0x63, 0xC8], 2, 3),          # movsxd cx, ax
                ([0x48, 0x63, 0xC8], 8, 3),          # movsxd rcx, eax
                ([0x66, 0x48, 0x63, 0xC8], 8, 4),    # REX.W wins over 66
                ([0x44, 0x63, 0xC0], 4, 3),          # movsxd r8d, eax
                ([0x41, 0x63, 0xC8], 4, 3)):         # movsxd ecx, r8d
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.width, row.size),
                             ("movsxd", width, size))

    def test_r32_negative_zero_extends_not_sign_extends(self):
        m = machine()
        m.regs[x86_115.RAX] = 0x1122334480000001
        m.regs[x86_115.RCX] = 0xFFFFFFFFFFFFFFFF
        step(m, [0x63, 0xC8])                        # movsxd ecx, eax
        self.assertEqual(m.regs[x86_115.RCX], 0x80000001)
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334480000001)

    def test_r32_positive_and_same_register(self):
        m = machine()
        m.regs[x86_115.RAX] = 0x112233447FFFFFFF
        step(m, [0x63, 0xC0])                        # movsxd eax, eax
        self.assertEqual(m.regs[x86_115.RAX], 0x7FFFFFFF)

    def test_r16_preserves_upper_bits(self):
        m = machine()
        m.regs[x86_115.RAX] = 0x1122334455668001
        m.regs[x86_115.RCX] = 0xAABBCCDDEEFF0011
        step(m, [0x66, 0x63, 0xC8])                  # movsxd cx, ax
        self.assertEqual(m.regs[x86_115.RCX], 0xAABBCCDDEEFF8001)

    def test_rex_w_still_sign_extends_dword(self):
        for raw in ([0x48, 0x63, 0xC8], [0x66, 0x48, 0x63, 0xC8]):
            m = machine()
            m.regs[x86_115.RAX] = 0x1122334480000001
            step(m, raw)                             # movsxd rcx, eax
            self.assertEqual(m.regs[x86_115.RCX], 0xFFFFFFFF80000001)

    def test_extended_registers_without_rex_w(self):
        m = machine()
        m.regs[x86_115.RAX] = 0xFFFFFFFF80000002
        step(m, [0x44, 0x63, 0xC0])                  # movsxd r8d, eax
        self.assertEqual(m.regs[8], 0x80000002)
        m.regs[8] = 0x11223344FFFFFFFE
        step(m, [0x41, 0x63, 0xC8])                  # movsxd ecx, r8d
        self.assertEqual(m.regs[x86_115.RCX], 0xFFFFFFFE)

    def test_memory_source_reads_only_operand_width(self):
        m = machine()
        addr = m.regs[x86_115.RSP]
        m.regs[x86_115.RAX] = addr
        m.memory.write(addr, 8, 0x1122334480000003)
        step(m, [0x63, 0x08])                        # movsxd ecx, [rax]
        self.assertEqual(m.regs[x86_115.RCX], 0x80000003)
        m.regs[x86_115.RCX] = 0xAABBCCDDEEFF0011
        step(m, [0x66, 0x63, 0x08])                  # movsxd cx, [rax]
        self.assertEqual(m.regs[x86_115.RCX], 0xAABBCCDDEEFF0003)

    def test_flags_untouched(self):
        m = machine()
        m.cf = m.zf = m.sf = m.of = True
        m.regs[x86_115.RAX] = 0x80000001
        step(m, [0x63, 0xC8])
        self.assertTrue(all((m.cf, m.zf, m.sf, m.of)))


if __name__ == "__main__":
    unittest.main()
