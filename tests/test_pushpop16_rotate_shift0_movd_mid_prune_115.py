"""Standalone tests for push/pop r16, group-2 rotates/SAL, shift-count-0,
movd in/out, in the mid_market_order_builder and prune_user_states node #115 evaluators (#115).
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

for _name, _attrs in (("elf_index", {"sections": lambda blob: []}),
                      ("fde_extents", {"eh_frame_records": lambda blob, sections: (None, [])})):
    if _name not in sys.modules:
        _mod = types.ModuleType(_name)
        for _key, _value in _attrs.items():
            setattr(_mod, _key, _value)
        sys.modules[_name] = _mod


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MID = load("mid_market_order_builder_115")
PRUNE = load("prune_user_states_115")
MODULES = (MID, PRUNE)
RAX, RCX, RDX, RBX, RSP = 0, 1, 2, 3, 4


def run(module, code, regs=None, xmm=None, flags=None):
    machine = module.Machine(None)
    machine.regs = [0] * 16
    machine.regs[RSP] = module.STACK_TOP - 0x100
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for index, value in (xmm or {}).items():
        machine.xmm[index] = value
    for name, value in (flags or {}).items():
        setattr(machine, name, value)
    blob = bytes(code) + b"\x90" * 16
    row = module.decode(lambda va, count: blob[:count], 0x1000)
    machine.step(row)
    return machine, row


class BothEvaluators(unittest.TestCase):
    def test_push_pop_r16(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                machine, row = run(module, [0x66, 0x50], {RAX: 0x1122334455667788})
                self.assertEqual(row.width, 2)
                self.assertEqual(machine.regs[RSP], module.STACK_TOP - 0x102)
                self.assertEqual(machine.memory.read(machine.regs[RSP], 2), 0x7788)
                machine.regs[RCX] = 0xAABBCCDDEEFF0011
                blob = bytes([0x66, 0x59]) + b"\x90" * 16
                machine.step(module.decode(lambda va, count: blob[:count], 0x1000))
                self.assertEqual(machine.regs[RSP], module.STACK_TOP - 0x100)
                self.assertEqual(machine.regs[RCX], 0xAABBCCDDEEFF7788)

    def test_shift_count_zero_preserves_upper_and_flags(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                machine, _ = run(module, [0xC1, 0xE0, 0x00],
                                 {RAX: 0xDEADBEEF00000001},
                                 flags={"cf": True, "zf": True})
                self.assertEqual(machine.regs[RAX], 0xDEADBEEF00000001)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.zf)
                machine, _ = run(module, [0xD3, 0xE0],
                                 {RAX: 0xDEADBEEF00000001, RCX: 32},
                                 flags={"cf": True})
                self.assertEqual(machine.regs[RAX], 0xDEADBEEF00000001)
                self.assertTrue(machine.cf)

    def test_rotates_and_sal(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                machine, row = run(module, [0xD1, 0xC0], {RAX: 0x80000001},
                                   flags={"zf": True})
                self.assertEqual(row.op, "rol")
                self.assertEqual(machine.regs[RAX], 3)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)
                self.assertTrue(machine.zf)  # rotates preserve ZF/SF/PF
                machine, row = run(module, [0xD2, 0xC8], {RAX: 0x81, RCX: 1})
                self.assertEqual((row.op, row.width), ("ror", 1))
                self.assertEqual(machine.regs[RAX], 0xC0)
                self.assertTrue(machine.cf)
                self.assertFalse(machine.of)
                machine, row = run(module, [0xD1, 0xD0], {RAX: 0x80000000})
                self.assertEqual(row.op, "rcl")
                self.assertEqual(machine.regs[RAX], 0)
                self.assertTrue(machine.cf)
                machine, row = run(module, [0xD1, 0xF0], {RAX: 0x40000000})
                self.assertEqual(row.op, "shl")  # sal alias
                self.assertEqual(machine.regs[RAX], 0x80000000)
                self.assertFalse(machine.cf)

    def test_movd_in_and_out(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                machine, row = run(module, [0x66, 0x0F, 0x6E, 0xC0],
                                   {RAX: 0xDEADBEEF12345678},
                                   xmm={0: (1 << 128) - 1})
                self.assertEqual(row.op, "movd")
                self.assertEqual(machine.xmm[0], 0x12345678)
                machine, row = run(module, [0x66, 0x0F, 0x7E, 0xC0],
                                   {RAX: 0xDEADBEEF00000000},
                                   xmm={0: 0xCAFEBABE12345678})
                self.assertEqual(row.op, "movd")
                self.assertEqual(machine.regs[RAX], 0x12345678)



if __name__ == "__main__":
    unittest.main()
