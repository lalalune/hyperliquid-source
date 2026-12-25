import importlib.util
import math
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / f'{name}.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODULES = [load('ledger_maps_115'), load('ledger_push_115')]


def packed_floats(values):
    raw = struct.pack('<4f', *values)
    return [int.from_bytes(raw[:8], 'little'), int.from_bytes(raw[8:], 'little')]


def lanes(machine, idx):
    raw = machine.xmm[idx][0].to_bytes(8, 'little') + machine.xmm[idx][1].to_bytes(8, 'little')
    return list(struct.unpack('<4I', raw))


class Cvttps2dqTest(unittest.TestCase):
    def run_reg(self, mod, code, src_idx, values):
        ins = mod.decode_one(bytes(code), 0, 0x100000)
        self.assertEqual(ins.op, 'cvttps2dq')
        machine = mod.Machine(None, [])
        machine.xmm[src_idx] = packed_floats(values)
        machine.cf = machine.zf = True
        machine.do_sse(ins)
        self.assertTrue(machine.cf and machine.zf)
        return machine

    def test_register_truncation_and_indefinite(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = self.run_reg(mod, [0xf3, 0x0f, 0x5b, 0xca], 2,
                                 [1.9, -1.9, 2147483648.0, math.nan])
                self.assertEqual(lanes(m, 1), [1, 0xffffffff, 0x80000000, 0x80000000])

    def test_boundaries(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = self.run_reg(mod, [0xf3, 0x0f, 0x5b, 0xca], 2,
                                 [-2147483648.0, 2147483520.0, -0.9, math.inf])
                self.assertEqual(lanes(m, 1), [0x80000000, 2147483520, 0, 0x80000000])

    def test_rex_r_b(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = self.run_reg(mod, [0xf3, 0x45, 0x0f, 0x5b, 0xca], 10,
                                 [3.5, -3.5, 0.0, -2147483904.0])
                self.assertEqual(lanes(m, 9), [3, 0xfffffffd, 0, 0x80000000])

    def test_memory_source_and_alignment(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                ins = mod.decode_one(bytes([0xf3, 0x0f, 0x5b, 0x08]), 0, 0x100000)
                machine = mod.Machine(None, [])
                arena = machine.arena(64)
                machine.regs[0] = arena.base
                raw = struct.pack('<4f', 2.9, -2.9, 100.5, -100.5)
                machine.store(arena.base, 8, int.from_bytes(raw[:8], 'little'))
                machine.store(arena.base + 8, 8, int.from_bytes(raw[8:], 'little'))
                machine.do_sse(ins)
                self.assertEqual(lanes(machine, 1), [2, 0xfffffffe, 100, 0xffffff9c])
                machine.regs[0] = arena.base + 4
                with self.assertRaises(mod.Unmodelled):
                    machine.do_sse(ins)

    def test_other_prefixes_rejected(self):
        for mod in MODULES:
            for code in ([0x66, 0x0f, 0x5b, 0xca], [0xf2, 0x0f, 0x5b, 0xca],
                         [0x0f, 0x5b, 0xca]):
                with self.subTest(mod=mod.__name__, code=code):
                    with self.assertRaises(mod.EvidenceError):
                        mod.decode_one(bytes(code), 0, 0x100000)


if __name__ == '__main__':
    unittest.main()
