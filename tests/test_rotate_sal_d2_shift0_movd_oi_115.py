#!/usr/bin/env python3
"""Group-2 rotates/SAL, d2 byte shifts, shift count 0 and movd-out for the oi evaluators (#115)."""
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


MODULES = [load("oi_cap_predicate_115"), load("oi_price_gate_115")]


def run(module, code, regs=None, cf=False, zf=False, xmm=None):
    machine = module.Machine(None)
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.cf = cf
    machine.zf = zf
    for index, value in (xmm or {}).items():
        machine.xmm[index] = value
    row = module.decode(lambda va, count: bytes(code) + bytes(16), 0x1000)
    machine.step(row)
    return machine, row


class RotateSalD2Shift0MovdOiTest(unittest.TestCase):
    def test_ror_rcl_rcr_sal(self):
        for module in MODULES:
            machine, row = run(module, [0xD1, 0xC8], {0: 1}, zf=True)  # ror eax, 1
            self.assertEqual((row.op, machine.regs[0], machine.cf, machine.of, machine.zf),
                             ("ror", 0x80000000, True, True, True))
            machine, _ = run(module, [0xD1, 0xD0], {0: 0x80000000}, cf=True)  # rcl eax, 1
            self.assertEqual((machine.regs[0], machine.cf, machine.of), (1, True, True))
            machine, _ = run(module, [0xD1, 0xD8], {0: 0}, cf=True)  # rcr eax, 1
            self.assertEqual((machine.regs[0], machine.cf, machine.of), (0x80000000, False, True))
            machine, row = run(module, [0xD1, 0xF0], {0: 0x40000000})  # sal eax, 1
            self.assertEqual((row.op, machine.regs[0], machine.cf), ("sal", 0x80000000, False))

    def test_d2_byte_shift_by_cl(self):
        for module in MODULES:
            machine, row = run(module, [0xD2, 0xE0], {0: 0x1122334455667741, 1: 2})  # shl al, cl
            self.assertEqual((row.op, row.width, machine.regs[0]), ("shl", 1, 0x1122334455667704))

    def test_shift_count_zero_clears_the_upper_half_and_keeps_flags(self):
        for module in MODULES:
            for code, regs in (([0xD3, 0xE0], {0: 0x1122334455667788, 1: 32}),
                               ([0xC1, 0xE0, 0x20], {0: 0x1122334455667788})):
                machine, _ = run(module, code, regs, cf=True, zf=True)
                self.assertEqual((machine.regs[0], machine.cf, machine.zf),
                                 (0x55667788, True, True))

    def test_movd_out(self):
        for module in MODULES:
            machine, row = run(module, [0x66, 0x0F, 0x7E, 0xC8], {0: 0x1122334455667788},
                               xmm={1: 0xA5A5A5A5DEADBEEF})  # movd eax, xmm1
            self.assertEqual((row.op, machine.regs[0]), ("movd", 0xDEADBEEF))


if __name__ == "__main__":
    unittest.main()
