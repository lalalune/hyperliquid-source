"""PSUBQ (66 0F FB) in the ledger-maps and ledger-push x86 interpreters (#115)."""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
U64 = (1 << 64) - 1


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / f'{name}_115.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODULES = [load('ledger_maps'), load('ledger_push')]


class Psubq(unittest.TestCase):
    def run_insn(self, mod, code, xmm=None, regs=None, mem=None):
        ins = mod.decode_one(code + b'\x90' * 8, 0, 0x1000)
        ret = mod.decode_one(b'\xc3' + b'\x90' * 8, 0, 0x1000 + ins.size)
        m = mod.Machine(None, [ins, ret])
        for idx, val in (xmm or {}).items():
            m.xmm[idx] = list(val)
        for idx, val in (regs or {}).items():
            m.regs[idx] = val
        if mem is not None:
            arena = m.arena(64)
            m.store(arena.base, 8, mem[0])
            m.store(arena.base + 8, 8, mem[1])
            m.regs[0] = arena.base
        m.cf = m.zf = m.sf = m.of = m.pf = True
        m.run(0x1000)
        return ins, m

    def test_decode_and_lane_subtract(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # psubq xmm1, xmm2: lanes wrap independently, no cross-lane borrow.
                ins, m = self.run_insn(mod, b'\x66\x0f\xfb\xca',
                                       xmm={1: [0, 1], 2: [1, 0]})
                self.assertEqual((ins.op, ins.ops, ins.width, ins.size),
                                 ('psubq', (('x', 1), ('x', 2)), 128, 4))
                self.assertEqual(m.xmm[1], [U64, 1])
                self.assertEqual(m.xmm[2], [1, 0])  # source preserved
                # Flags are not affected by PSUBQ.
                self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)
                _, m = self.run_insn(mod, b'\x66\x0f\xfb\xca',
                                     xmm={1: [5, 7], 2: [5, 9]})
                self.assertEqual(m.xmm[1], [0, U64 - 1])

    def test_memory_source_and_rex(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # psubq xmm1, [rax] (aligned m128)
                _, m = self.run_insn(mod, b'\x66\x0f\xfb\x08',
                                     xmm={1: [10, 20]}, mem=[3, 25])
                self.assertEqual(m.xmm[1], [7, U64 - 4])
                # REX.R/B extend both XMM operands: psubq xmm9, xmm10
                ins, m = self.run_insn(mod, b'\x66\x4d\x0f\xfb\xca',
                                       xmm={9: [100, 0], 10: [1, 2]})
                self.assertEqual(ins.ops, (('x', 9), ('x', 10)))
                self.assertEqual(m.xmm[9], [99, U64 - 1])

    def test_mandatory_prefix_required(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # Prefix-less 0F FB is the MMX form; F2/F3 forms do not exist.
                for code in (b'\x0f\xfb\xca', b'\xf2\x0f\xfb\xca', b'\xf3\x0f\xfb\xca'):
                    with self.assertRaises(mod.EvidenceError):
                        mod.decode_one(code + b'\x90' * 8, 0, 0x1000)


if __name__ == '__main__':
    unittest.main()
