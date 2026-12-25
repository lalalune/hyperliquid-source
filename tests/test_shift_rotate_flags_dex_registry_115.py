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
        # shl with a masked count above the operand width: result 0, CF 0
        # (every original bit has been shifted out), no crash.
        m = self.run_ins(mod, 'shl', 1, 0xFF, 9, cf=True)
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.zf), (0, False, True))
        m = self.run_ins(mod, 'shl', 2, 0xFFFF, 17, cf=True)
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf, m.zf), (0, False, True))
        # shl by exactly the width: CF is the original LSB.
        m = self.run_ins(mod, 'shl', 1, 0x01, 8)
        self.assertEqual((m.regs[0] & 0xFF, m.cf), (0, True))
        # rol full turn is not count zero: CF still comes from the result.
        m = self.run_ins(mod, 'rol', 1, 0x81, 8, cf=False)
        self.assertEqual((m.regs[0] & 0xFF, m.cf), (0x81, True))
        m = self.run_ins(mod, 'rol', 1, 0x80, 8, cf=True)
        self.assertEqual((m.regs[0] & 0xFF, m.cf), (0x80, False))
        m = self.run_ins(mod, 'rol', 2, 0x8001, 16, cf=False)
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf), (0x8001, True))
        # rol count 9 on a byte rotates by 1 but OF is only defined for a
        # masked count of exactly 1, so it must be undefined, not computed.
        m = self.run_ins(mod, 'rol', 1, 0x81, 9)
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.of), (0x03, True, None))
        # rol count 1 keeps the defined OF = MSB(result) xor CF.
        m = self.run_ins(mod, 'rol', 1, 0x81, 1)
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.of), (0x03, True, True))
        # Masked count zero leaves destination and flags alone.
        m = self.run_ins(mod, 'rol', 1, 0x81, 32, cf=True, of=True)
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.of), (0x81, True, True))

    def test_container_writers(self):
        self.check(load('dex_registry_container_writers_115'))

    def test_entry_stages(self):
        self.check(load('dex_registry_entry_stages_115'))


if __name__ == '__main__':
    unittest.main()
