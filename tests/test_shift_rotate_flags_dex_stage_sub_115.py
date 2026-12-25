import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / f'{name}.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ShiftRotateFlagsTest(unittest.TestCase):
    def run_ins(self, mod, mn, size, val, cnt, cf=False, of=False):
        ins = {0x1000: mod.Insn(va=0x1000, length=3, mn=mn, size=size,
                                a=('r', 0), b=('i', cnt)),
               0x1003: mod.Insn(va=0x1003, length=1, mn='ret', size=size)}
        orig = mod.decode
        mod.decode = lambda image, va: ins[va]
        try:
            mac = mod.Machine(type('Img', (), {'reloc': {}})(), set(), {}, {}, set())
            mac.regs[0] = val
            mac.cf, mac.of = cf, of
            mac.run(0x1000)
        finally:
            mod.decode = orig
        return mac

    def check(self, mod):
        # shl with a masked count above the operand width (reachable via
        # 66 C1 /4 imm8 17..31): result 0, CF 0, and no negative shift.
        m = self.run_ins(mod, 'shl', 2, 0xFFFF, 17, cf=True)
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf, m.zf), (0, False, True))
        m = self.run_ins(mod, 'shl', 2, 0xFFFF, 31, cf=True)
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf, m.zf), (0, False, True))
        # shl by exactly the width: CF is the original LSB.
        m = self.run_ins(mod, 'shl', 2, 0x0001, 16)
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf), (0, True))
        m = self.run_ins(mod, 'shl', 2, 0x8000, 16, cf=True)
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf), (0, False))
        # rol full turn is not count zero: CF still comes from the result.
        m = self.run_ins(mod, 'rol', 2, 0x8001, 16, cf=False)
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf, m.of), (0x8001, True, None))
        m = self.run_ins(mod, 'rol', 2, 0x8000, 16, cf=True)
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf), (0x8000, False))
        # rol count 17 on a word rotates by 1 but OF is only defined for a
        # masked count of exactly 1, so it must be undefined, not computed.
        m = self.run_ins(mod, 'rol', 2, 0x8001, 17)
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf, m.of), (0x0003, True, None))
        # rol count 1 keeps the defined OF = MSB(result) xor CF.
        m = self.run_ins(mod, 'rol', 2, 0x8001, 1)
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf, m.of), (0x0003, True, True))
        # Masked count zero leaves destination and flags alone.
        m = self.run_ins(mod, 'rol', 2, 0x8001, 32, cf=True, of=True)
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf, m.of), (0x8001, True, True))
        m = self.run_ins(mod, 'shl', 2, 0x8001, 0, cf=True, of=True)
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf, m.of), (0x8001, True, True))

    def test_stage_writers(self):
        self.check(load('dex_registry_stage_writers_115'))

    def test_sub_deployers(self):
        self.check(load('dex_registry_sub_deployers_115'))


if __name__ == '__main__':
    unittest.main()
