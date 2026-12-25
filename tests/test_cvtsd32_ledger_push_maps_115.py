#!/usr/bin/env python3
"""32-bit cvtsi2sd/cvttsd2si in the ledger_push/ledger_maps x86-64 emulators (#115).

Without REX.W both conversions are 32-bit: cvtsi2sd sign-extends a signed
32-bit source, and cvttsd2si range-checks against 2**31 and returns the
32-bit indefinite value 0x80000000 on overflow/NaN.
"""
import importlib.util
import math
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Cvtsd32Test(unittest.TestCase):
    def run_one(self, mod, code, setup):
        ins = mod.decode_one(bytes.fromhex(code), 0, 0x1000)
        ret = mod.Insn(0x1000 + ins.size, 1, "ret", (), 64, b"\xc3")
        machine = mod.Machine(None, [ins, ret])
        setup(machine)
        machine.run(0x1000)
        return machine

    def check(self, mod):
        # cvtsi2sd xmm1, eax: 0x80000000 is -2**31, 0xffffffff is -1.
        for eax, want in ((0x80000000, -2147483648.0), (0xFFFFFFFF, -1.0), (7, 7.0)):
            m = self.run_one(mod, "f20f2ac8", lambda m, v=eax: (m.regs.__setitem__(0, v),
                             m.xmm.__setitem__(1, [0, 0x1122334455667788])))
            self.assertEqual(m.xmm[1], [bits(want), 0x1122334455667788])
        # REX.W control: cvtsi2sd xmm1, rax with rax=-1 stays -1.0.
        m = self.run_one(mod, "f2480f2ac8", lambda m: m.regs.__setitem__(0, (1 << 64) - 1))
        self.assertEqual(m.xmm[1][0], bits(-1.0))
        # cvttsd2si ecx, xmm0: overflow and NaN give 0x80000000, zero-extended.
        for value in (3.0e9, -2147483649.0, math.nan, math.inf):
            m = self.run_one(mod, "f20f2cc8", lambda m, v=value: (m.regs.__setitem__(1, (1 << 64) - 1),
                             m.xmm.__setitem__(0, [bits(v), 0])))
            self.assertEqual(m.regs[1], 0x80000000)
        # In-range 32-bit truncation still works and zero-extends.
        m = self.run_one(mod, "f20f2cc8", lambda m: (m.regs.__setitem__(1, (1 << 64) - 1),
                         m.xmm.__setitem__(0, [bits(-5.9), 0])))
        self.assertEqual(m.regs[1], 0xFFFFFFFB)
        # REX.W control: NaN gives the 64-bit indefinite value.
        m = self.run_one(mod, "f2480f2cc8", lambda m: m.xmm.__setitem__(0, [bits(math.nan), 0]))
        self.assertEqual(m.regs[1], 1 << 63)

    def test_ledger_push(self):
        self.check(load("ledger_push_115"))

    def test_ledger_maps(self):
        self.check(load("ledger_maps_115"))


if __name__ == "__main__":
    unittest.main()
