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


class PushfPopfRexWWinsOver66Tests(unittest.TestCase):
    def test_decode_66_rex_w_is_64_bit(self):
        # REX.W takes precedence over the 66 operand-size prefix:
        # 66 48 9C/9D are PUSHFQ/POPFQ, not the 16-bit forms.
        for raw, op in (([0x66, 0x48, 0x9C], "pushf"),
                        ([0x66, 0x48, 0x9D], "popf")):
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.width, row.size), (op, 8, 3))

    def test_pushf_66_rex_w_moves_rsp_by_8(self):
        m = machine()
        top = m.regs[x86_115.RSP]
        step(m, [0x66, 0x48, 0x9C])
        self.assertEqual(m.regs[x86_115.RSP], top - 8)
        self.assertEqual(m.memory.read(top - 8, 8), 0x202)

    def test_popf_66_rex_w_moves_rsp_by_8_and_loads_flags(self):
        m = machine()
        top = m.regs[x86_115.RSP]
        m.memory.write(top, 8, 0xED7)  # CF/PF/AF/ZF/SF/DF/OF + reserved/IF
        step(m, [0x66, 0x48, 0x9D])
        self.assertEqual(m.regs[x86_115.RSP], top + 8)
        self.assertTrue(all((m.cf, m.pf, m.af, m.zf, m.sf, m.df, m.of)))

    def test_plain_66_stays_16_bit(self):
        m = machine()
        top = m.regs[x86_115.RSP]
        step(m, [0x66, 0x9C])
        self.assertEqual(m.regs[x86_115.RSP], top - 2)
        step(m, [0x66, 0x9D])
        self.assertEqual(m.regs[x86_115.RSP], top)


if __name__ == "__main__":
    unittest.main()
