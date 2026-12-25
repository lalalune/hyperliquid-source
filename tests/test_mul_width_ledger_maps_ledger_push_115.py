import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / f'{name}.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class MulWidthTest(unittest.TestCase):
    def run_mul(self, mod, bits, rax, src, rdx=0):
        ins = [mod.Insn(0x1000, 3, 'mul', (('r', 3, bits),), bits, b''),
               mod.Insn(0x1003, 1, 'ret', (), 64, b'')]
        mac = mod.Machine(None, ins)
        mac.regs[0], mac.regs[3], mac.regs[2] = rax, src, rdx
        mac.run(0x1000)
        return mac

    def check(self, mod):
        # 32-bit: EDX:EAX split, both halves zero-extended, CF/OF = EDX != 0.
        m = self.run_mul(mod, 32, 0xffffffff, 2, rdx=0xaaaa_0000)
        self.assertEqual((m.regs[0], m.regs[2], m.cf, m.of),
                         (0xfffffffe, 1, True, True))
        m = self.run_mul(mod, 32, 3, 4, rdx=0xaaaa_0000)
        self.assertEqual((m.regs[0], m.regs[2], m.cf, m.of), (12, 0, False, False))
        # 16-bit: DX:AX split, upper bits of RAX/RDX preserved.
        m = self.run_mul(mod, 16, 0x1234_ffff, 2, rdx=0xaaaa_0000)
        self.assertEqual((m.regs[0], m.regs[2], m.cf, m.of),
                         (0x1234_fffe, 0xaaaa_0001, True, True))
        # 64-bit: RDX:RAX split unchanged.
        m = self.run_mul(mod, 64, (1 << 64) - 1, 2)
        self.assertEqual((m.regs[0], m.regs[2], m.cf, m.of),
                         ((1 << 64) - 2, 1, True, True))

    def test_ledger_maps(self):
        self.check(load('ledger_maps_115'))

    def test_ledger_push(self):
        self.check(load('ledger_push_115'))


if __name__ == '__main__':
    unittest.main()
