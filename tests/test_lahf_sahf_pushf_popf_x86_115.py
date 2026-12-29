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


class LahfSahfPushfPopfTests(unittest.TestCase):
    def test_decode_forms(self):
        for raw, op, width, size in (
                ([0x9C], "pushf", 8, 1), ([0x66, 0x9C], "pushf", 2, 2),
                ([0x48, 0x9C], "pushf", 8, 2), ([0x9D], "popf", 8, 1),
                ([0x66, 0x9D], "popf", 2, 2), ([0x48, 0x9D], "popf", 8, 2),
                ([0x9E], "sahf", 1, 1), ([0x9F], "lahf", 1, 1),
                ([0x48, 0x9F], "lahf", 1, 2), ([0x66, 0x9E], "sahf", 1, 2)):
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.width, row.size), (op, width, size))

    def test_sahf_lahf_round_trip_every_ah(self):
        # AH = SF:ZF:0:AF:0:PF:1:CF; the two zero bits and the
        # reserved one are synthesized by LAHF, OF is untouched.
        for ah in range(256):
            m = machine()
            m.of = True
            m.regs[x86_115.RAX] = 0x1122334455667788 & ~0xFF00 | ah << 8
            step(m, [0x9E])                       # sahf
            self.assertTrue(m.of)
            m.regs[x86_115.RAX] &= ~0xFF00
            step(m, [0x9F])                       # lahf
            self.assertEqual(m.regs[x86_115.RAX] >> 8 & 0xFF, ah & 0xD5 | 0x02)
            self.assertEqual(m.regs[x86_115.RAX] & ~0xFF00,
                             0x1122334455667788 & ~0xFF00)

    def test_sahf_supplies_concrete_parity(self):
        m = machine()
        m.unsupported_flags.update(("pf", "af"))
        m.regs[x86_115.RAX] = 0x0400              # AH with PF set
        step(m, [0x9E])
        self.assertTrue(m.condition(0xA))         # jp
        self.assertFalse(m.condition(0xB))        # jnp

    def test_lahf_and_pushf_read_integer_af_after_add(self):
        # Add/sub supply AF: 0x0F + 1 carries out of bit 3, so both
        # LAHF and PUSHF copy AF = 1 instead of refusing.
        m = machine()
        m.regs[x86_115.RAX] = 0x0F
        step(m, [0x48, 0x83, 0xC0, 0x01])         # add rax, 1
        step(m, [0x9F])                           # lahf
        self.assertEqual(m.regs[x86_115.RAX] >> 8 & 0xFF, 0x12)
        m = machine()
        m.regs[x86_115.RAX] = 0x0F
        step(m, [0x48, 0x83, 0xC0, 0x01])         # add rax, 1
        top = m.regs[x86_115.RSP]
        step(m, [0x9C])                           # pushfq
        self.assertEqual(m.memory.read(top - 8, 8), 0x212)

    def test_pushf_popf_round_trip(self):
        m = machine()
        m.regs[x86_115.RAX] = 0xD500              # SF/ZF/AF/PF/CF all set
        step(m, [0x9E])                           # sahf
        m.of = m.df = True
        top = m.regs[x86_115.RSP]
        step(m, [0x9C])                           # pushfq
        self.assertEqual(m.regs[x86_115.RSP], top - 8)
        self.assertEqual(m.memory.read(top - 8, 8), 0xED7)
        m.cf = m.pf = m.af = m.zf = m.sf = m.df = m.of = False
        m.unsupported_flags.update(("cf", "pf", "af", "zf", "sf", "of"))
        step(m, [0x9D])                           # popfq
        self.assertEqual(m.regs[x86_115.RSP], top)
        self.assertTrue(all((m.cf, m.pf, m.af, m.zf, m.sf, m.df, m.of)))
        self.assertEqual(m.unsupported_flags, set())
        step(m, [0x9F])                           # lahf
        self.assertEqual(m.regs[x86_115.RAX] >> 8 & 0xFF, 0xD7)

    def test_pushf_popf_sixteen_bit_forms(self):
        m = machine()
        top = m.regs[x86_115.RSP]
        step(m, [0x66, 0x9C])                     # pushf
        self.assertEqual(m.regs[x86_115.RSP], top - 2)
        self.assertEqual(m.memory.read(top - 2, 2), 0x202)
        m.memory.write(top - 2, 2, 0xD7)
        step(m, [0x66, 0x9D])                     # popf
        self.assertEqual(m.regs[x86_115.RSP], top)
        self.assertTrue(all((m.cf, m.pf, m.af, m.zf, m.sf)))
        self.assertFalse(m.of)

    def test_popf_trap_flag_refused_without_popping(self):
        m = machine()
        top = m.regs[x86_115.RSP]
        m.memory.write(top, 8, 0x100)             # TF
        with self.assertRaisesRegex(x86_115.Halt, "trap flag"):
            step(m, [0x9D])
        self.assertEqual(m.regs[x86_115.RSP], top)
        self.assertFalse(m.cf)

    def test_popcnt_supplies_af_and_pf_for_lahf(self):
        m = machine()
        m.regs[x86_115.RCX] = 0b1011
        step(m, [0xF3, 0x48, 0x0F, 0xB8, 0xC1])   # popcnt rax, rcx
        self.assertEqual(m.regs[x86_115.RAX], 3)
        step(m, [0x9F])                           # lahf: only reserved bit
        self.assertEqual(m.regs[x86_115.RAX] >> 8 & 0xFF, 0x02)

    def test_lahf_refuses_af_after_double_shift(self):
        # SHLD supplies PF but AF is undefined, so LAHF still refuses.
        m = machine()
        m.regs[x86_115.RDI] = 1 << 60
        m.regs[x86_115.RSI] = 2
        step(m, [0x48, 0x0F, 0xA4, 0xF7, 0x04])   # shld rdi, rsi, 4
        with self.assertRaisesRegex(x86_115.Halt, "flag read: af"):
            step(m, [0x9F])


if __name__ == "__main__":
    unittest.main()
