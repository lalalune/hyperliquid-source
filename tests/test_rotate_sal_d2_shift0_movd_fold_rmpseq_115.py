#!/usr/bin/env python3
"""Group-2 rotates/SAL, d0/d2/d3 shifts, shift count 0 and movd (#115)."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for name, attr in (("elf_index", "sections"), ("fde_extents", "eh_frame_records")):
    stub = types.ModuleType(name)
    setattr(stub, attr, lambda *args, **kwargs: None)
    sys.modules.setdefault(name, stub)


def load(module_name):
    spec = importlib.util.spec_from_file_location(module_name, ROOT / "tools" / (module_name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


OI = load("oi_fold_scale_115")
RMP = load("re015_rmp_seq_newtype_115")


def run_oi(code, regs=None, cf=False, zf=False, xmm=None):
    machine = OI.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.cf, machine.zf = cf, zf
    for index, value in (xmm or {}).items():
        machine.xmm[index] = value
    row = OI.decode(lambda va, count: bytes(code) + bytes(16), 0x1000)
    machine.step(row)
    return machine, row


class _Image:
    def __init__(self, code):
        self._code = bytes(code) + bytes(16)

    def code(self, va, size):
        return self._code[:size]


def run_rmp(code, regs=None, cf=False, zf=False):
    machine = RMP.Machine(_Image(code))
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.cf, machine.zf, machine.of = cf, zf, False
    machine.step(0x1000)
    return machine


def run_both(code, regs=None, cf=False, zf=False):
    return [run_oi(code, regs, cf, zf)[0], run_rmp(code, regs, cf, zf)]


class RotateSalD2Shift0MovdFoldRmpSeqTest(unittest.TestCase):
    def test_rol_ror_rcl_rcr_sal(self):
        cases = [
            ([0xD1, 0xC0], {0: 0x80000000}, False, (1, True, True)),          # rol eax, 1
            ([0xD1, 0xC8], {0: 1}, False, (0x80000000, True, True)),          # ror eax, 1
            ([0xD1, 0xD0], {0: 0x80000000}, True, (1, True, True)),           # rcl eax, 1
            ([0xD1, 0xD8], {0: 0}, True, (0x80000000, False, True)),          # rcr eax, 1
            ([0xD1, 0xF0], {0: 0x40000000}, False, (0x80000000, False, True)),  # sal eax, 1
        ]
        for code, regs, cf, expected in cases:
            for machine in run_both(code, regs, cf=cf, zf=True):
                self.assertEqual((machine.regs[0], machine.cf, machine.of), expected)
                if code != [0xD1, 0xF0]:  # rotates preserve ZF; sal sets it from the result
                    self.assertTrue(machine.zf)
        # sal sets ZF from the result, unlike rotates:
        for machine in run_both([0xD1, 0xF0], {0: 0x40000000}, zf=True):
            self.assertFalse(machine.zf)

    def test_d0_d2_byte_shifts(self):
        for machine in run_both([0xD0, 0xE0], {0: 0x1122334455667741}):  # shl al, 1
            self.assertEqual(machine.regs[0], 0x1122334455667782)
        for machine in run_both([0xD2, 0xE0], {0: 0x1122334455667741, 1: 2}):  # shl al, cl
            self.assertEqual(machine.regs[0], 0x1122334455667704)
        for machine in run_both([0xD2, 0xC8], {0: 0x1122334455667701, 1: 1}):  # ror al, cl
            self.assertEqual((machine.regs[0], machine.cf), (0x1122334455667780, True))
        for machine in run_both([0xD3, 0xE0], {0: 0x41, 1: 2}):  # shl eax, cl
            self.assertEqual(machine.regs[0], 0x104)

    def test_shift_count_zero_writes_nothing(self):
        for code, regs in (([0xD3, 0xE0], {0: 0x1122334455667788, 1: 32}),
                           ([0xC1, 0xE0, 0x20], {0: 0x1122334455667788}),
                           ([0xD3, 0xC0], {0: 0x1122334455667788, 1: 32})):
            for machine in run_both(code, regs, cf=True, zf=True):
                self.assertEqual((machine.regs[0], machine.cf, machine.zf),
                                 (0x1122334455667788, True, True))

    def test_movd_in_and_out_oi_fold(self):
        machine, row = run_oi([0x66, 0x0F, 0x6E, 0xC8], {0: 0x1122334455667788})  # movd xmm1, eax
        self.assertEqual((row.op, machine.xmm[1]), ("movd", 0x55667788))
        machine, row = run_oi([0x66, 0x0F, 0x7E, 0xC8], {0: 0x1122334455667788},
                              xmm={1: 0xA5A5A5A5DEADBEEF})  # movd eax, xmm1
        self.assertEqual((row.op, machine.regs[0]), ("movd", 0xDEADBEEF))


if __name__ == "__main__":
    unittest.main()
