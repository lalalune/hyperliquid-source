import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(machine, raw):
    machine.step(x86_115.decode(window(raw), 0))
    return machine


RAX, RCX = 0, 1


class BtZfTests(unittest.TestCase):
    def test_bt_marks_zf_undefined(self):
        machine = x86_115.Machine(None)
        step(machine, [0x31, 0xC0])          # xor eax, eax: ZF=1, defined
        self.assertTrue(machine.zf)
        self.assertNotIn("zf", machine.unsupported_flags)
        machine.regs[RAX] = 1
        machine.regs[RCX] = 0
        step(machine, [0x0F, 0xA3, 0xC8])    # bt eax, ecx: CF=1
        self.assertTrue(machine.cf)
        self.assertNotIn("cf", machine.unsupported_flags)
        for flag in ("of", "sf", "zf", "pf", "af"):
            self.assertIn(flag, machine.unsupported_flags)
        # A ZF consumer must refuse instead of reading the stale ZF.
        with self.assertRaises(x86_115.Halt):
            step(machine, [0x0F, 0x94, 0xC0])    # setz al
        # A CF consumer still works: CF is the one defined flag.
        step(machine, [0x0F, 0x92, 0xC0])        # setc al
        self.assertEqual(machine.regs[RAX] & 0xFF, 1)

    def test_bts_btr_btc_imm_mark_zf_undefined(self):
        # bts/btr/btc eax, 1 = 0f ba e8/f0/f8 01
        for raw in ([0x0F, 0xBA, 0xE8, 0x01], [0x0F, 0xBA, 0xF0, 0x01],
                    [0x0F, 0xBA, 0xF8, 0x01]):
            machine = x86_115.Machine(None)
            machine.regs[RAX] = 0b10
            step(machine, raw)
            self.assertTrue(machine.cf)
            self.assertIn("zf", machine.unsupported_flags)


if __name__ == "__main__":
    unittest.main()
