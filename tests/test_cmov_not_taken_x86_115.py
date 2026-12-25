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


class CmovNotTakenTests(unittest.TestCase):
    def test_decode_form(self):
        row = x86_115.decode(window([0x0F, 0x44, 0xC1]), 0)  # cmove eax, ecx
        self.assertEqual((row.op, row.width, row.size), ("cmov", 4, 3))

    def test_not_taken_r32_preserves_upper_bits(self):
        m = machine()
        m.zf = False
        m.regs[x86_115.RAX] = 0xDEADBEEF00000001
        m.regs[x86_115.RCX] = 0x1122334455667788
        step(m, [0x0F, 0x44, 0xC1])                 # cmove eax, ecx
        self.assertEqual(m.regs[x86_115.RAX], 0xDEADBEEF00000001)

    def test_taken_r32_zero_extends(self):
        m = machine()
        m.zf = True
        m.regs[x86_115.RAX] = 0xDEADBEEF00000001
        m.regs[x86_115.RCX] = 0x1122334455667788
        step(m, [0x0F, 0x44, 0xC1])                 # cmove eax, ecx
        self.assertEqual(m.regs[x86_115.RAX], 0x55667788)

    def test_not_taken_r64_and_r16_unchanged(self):
        m = machine()
        m.zf = False
        m.regs[x86_115.RCX] = 0xAABBCCDDEEFF0011
        m.regs[x86_115.RAX] = 0x1122334455667788
        step(m, [0x48, 0x0F, 0x44, 0xC8])            # cmove rcx, rax
        self.assertEqual(m.regs[x86_115.RCX], 0xAABBCCDDEEFF0011)
        step(m, [0x66, 0x0F, 0x44, 0xC8])            # cmove cx, ax
        self.assertEqual(m.regs[x86_115.RCX], 0xAABBCCDDEEFF0011)

    def test_taken_r16_preserves_upper_bits(self):
        m = machine()
        m.zf = True
        m.regs[x86_115.RCX] = 0xAABBCCDDEEFF0011
        m.regs[x86_115.RAX] = 0x1122334455667788
        step(m, [0x66, 0x0F, 0x44, 0xC8])            # cmove cx, ax
        self.assertEqual(m.regs[x86_115.RCX], 0xAABBCCDDEEFF7788)

    def test_not_taken_unmapped_memory_source_does_not_halt(self):
        m = machine()
        m.zf = False
        m.regs[x86_115.RAX] = 0x1000                # outside every mapping
        m.regs[x86_115.RCX] = 0xDEADBEEF00000001
        step(m, [0x0F, 0x44, 0x08])                  # cmove ecx, [rax]
        self.assertEqual(m.regs[x86_115.RCX], 0xDEADBEEF00000001)

    def test_taken_memory_source_is_read(self):
        m = machine()
        m.zf = True
        addr = m.regs[x86_115.RSP]
        m.regs[x86_115.RAX] = addr
        m.regs[x86_115.RCX] = 0xDEADBEEF00000001
        m.memory.write(addr, 8, 0x1122334480000003)
        step(m, [0x0F, 0x44, 0x08])                  # cmove ecx, [rax]
        self.assertEqual(m.regs[x86_115.RCX], 0x80000003)

    def test_flags_untouched(self):
        m = machine()
        m.cf = m.sf = m.of = True
        m.zf = False
        m.regs[x86_115.RAX] = 0xDEADBEEF00000001
        step(m, [0x0F, 0x44, 0xC1])                 # cmove eax, ecx
        self.assertTrue(all((m.cf, m.sf, m.of)))
        self.assertFalse(m.zf)


if __name__ == "__main__":
    unittest.main()
