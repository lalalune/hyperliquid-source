"""Standalone tests for group-2 rotates/SAL + D2, shift-count-0, idiv, movsx,
cwd/cdq, test/xchg/push-imm/ret-imm16/FF jmp+push forms, and (slice only)
push/pop r16, in the twap_advance and twap_slice node #115 evaluators (#115).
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


ADV = load("twap_advance_115")
SLICE = load("twap_slice_115")
MODULES = (ADV, SLICE)
RAX, RCX, RDX, RBX, RSP = 0, 1, 2, 3, 4


def run(module, code, regs=None, flags=None):
    machine = module.Machine(None)
    machine.regs = [0] * 16
    machine.regs[RSP] = module.STACK_TOP - 0x100
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for name, value in (flags or {}).items():
        setattr(machine, name, value)
    blob = bytes(code) + b"\x90" * 16
    row = module.decode(lambda va, count: blob[:count], 0x1000)
    nxt = machine.step(row)
    return machine, row, nxt


class BothEvaluators(unittest.TestCase):
    def test_rotates_sal_and_d2(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m, row, _ = run(module, [0xD1, 0xC0], {RAX: 0x80000001}, {"zf": True})
                self.assertEqual((row.op, m.regs[RAX]), ("rol", 3))
                self.assertTrue(m.cf and m.of and m.zf)
                m, row, _ = run(module, [0xD2, 0xC8], {RAX: 0x81, RCX: 1})
                self.assertEqual((row.op, row.width, m.regs[RAX]), ("ror", 1, 0xC0))
                m, row, _ = run(module, [0xD1, 0xD0], {RAX: 0x80000000})
                self.assertEqual((row.op, m.regs[RAX]), ("rcl", 0))
                self.assertTrue(m.cf)
                m, row, _ = run(module, [0xC1, 0xD8, 0x01], {RAX: 1}, {"cf": True})
                self.assertEqual((row.op, m.regs[RAX]), ("rcr", 0x80000000))
                self.assertTrue(m.cf)
                m, row, _ = run(module, [0xD1, 0xF0], {RAX: 0x40000000})
                self.assertEqual((row.op, m.regs[RAX]), ("shl", 0x80000000))  # sal

    def test_shift_count_zero_no_write(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m, _, _ = run(module, [0xC1, 0xE0, 0x00],
                              {RAX: 0xDEADBEEF00000001}, {"cf": True, "zf": True})
                self.assertEqual(m.regs[RAX], 0xDEADBEEF00000001)
                self.assertTrue(m.cf and m.zf)

    def test_idiv_and_movsx(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # idiv ebx: edx:eax = -7, ebx = 2 -> eax -3, edx -1
                m, row, _ = run(module, [0xF7, 0xFB],
                                {RAX: (-7) & 0xFFFFFFFF, RDX: 0xFFFFFFFF, RBX: 2})
                self.assertEqual(row.op, "idiv")
                self.assertEqual(m.regs[RAX], (-3) & 0xFFFFFFFF)
                self.assertEqual(m.regs[RDX], (-1) & 0xFFFFFFFF)
                # idiv bl: ax = -7, bl = 2 -> al -3, ah -1
                m, _, _ = run(module, [0xF6, 0xFB],
                              {RAX: 0x1234FFF9, RBX: 2})
                self.assertEqual(m.regs[RAX], 0x1234FFFD)
                # movsx eax, bl / movsx rax, bx (REX.W)
                m, row, _ = run(module, [0x0F, 0xBE, 0xC3], {RBX: 0x80})
                self.assertEqual((row.op, m.regs[RAX]), ("movsx", 0xFFFFFF80))
                m, _, _ = run(module, [0x48, 0x0F, 0xBF, 0xC3], {RBX: 0x8001})
                self.assertEqual(m.regs[RAX], 0xFFFFFFFFFFFF8001)
                with self.assertRaises(module.EvidenceError):
                    run(module, [0x0F, 0xBE, 0xC4])  # movsx eax, ah: no such form

    def test_cwd_cdq_test_xchg(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m, row, _ = run(module, [0x66, 0x99], {RAX: 0x8000, RDX: 0x1111111111110000})
                self.assertEqual((row.op, m.regs[RDX]), ("cwd", 0x111111111111FFFF))
                m, row, _ = run(module, [0x99], {RAX: 0x80000000, RDX: 0x1111111100000000})
                self.assertEqual((row.op, m.regs[RDX]), ("cdq", 0xFFFFFFFF))
                m, row, _ = run(module, [0xA9, 0x00, 0x00, 0x00, 0x80], {RAX: 0x80000000})
                self.assertEqual((row.op, row.size), ("test", 5))
                self.assertFalse(m.zf)
                self.assertTrue(m.sf)
                m, row, _ = run(module, [0x87, 0xD8], {RAX: 1, RBX: 2})
                self.assertEqual((row.op, m.regs[RAX], m.regs[RBX]), ("xchg", 2, 1))
                m, row, _ = run(module, [0x86, 0xD8], {RAX: 0x1101, RBX: 0x2202})
                self.assertEqual((m.regs[RAX], m.regs[RBX]), (0x1102, 0x2201))
                m, row, _ = run(module, [0x93], {RAX: 0xDEADBEEF00000001, RBX: 0x0000000200000003})
                self.assertEqual((m.regs[RAX], m.regs[RBX]), (3, 1))

    def test_push_imm_ret_imm_ff(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m, row, _ = run(module, [0x6A, 0xFF])
                self.assertEqual(m.regs[RSP], module.STACK_TOP - 0x108)
                self.assertEqual(m.memory.read(m.regs[RSP], 8), 0xFFFFFFFFFFFFFFFF)
                m, row, _ = run(module, [0x68, 0x00, 0x00, 0x00, 0x80])
                self.assertEqual(m.memory.read(m.regs[RSP], 8), 0xFFFFFFFF80000000)
                m, row, _ = run(module, [0xFF, 0xF3], {RBX: 0x1122334455667788})
                self.assertEqual(row.op, "pushrm")
                self.assertEqual(m.memory.read(m.regs[RSP], 8), 0x1122334455667788)
                m, row, nxt = run(module, [0xFF, 0xE3], {RBX: 0x4000})
                self.assertEqual((row.op, nxt), ("jmpi", 0x4000))
                m, row, _ = run(module, [0x6A, 0x2A])
                blob = bytes([0xC2, 0x08, 0x00]) + b"\x90" * 16
                nxt = m.step(module.decode(lambda va, count: blob[:count], 0x1000))
                self.assertEqual(nxt, 42)
                self.assertEqual(m.regs[RSP], module.STACK_TOP - 0x100 + 8)

    def test_66_rex_w_pushimm_jmpi_ret(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 66 48 68: REX.W wins -> imm32, 8-byte slot, sign-extended.
                m, row, _ = run(module, [0x66, 0x48, 0x68, 0x00, 0x00, 0x00, 0x80])
                self.assertEqual((row.size, row.width), (7, 8))
                self.assertEqual(m.regs[RSP], module.STACK_TOP - 0x108)
                self.assertEqual(m.memory.read(m.regs[RSP], 8), 0xFFFFFFFF80000000)
                m, row, _ = run(module, [0x66, 0x48, 0x6A, 0xFF])
                self.assertEqual((row.size, row.width), (4, 8))
                self.assertEqual(m.memory.read(m.regs[RSP], 8), 0xFFFFFFFFFFFFFFFF)
                # 66 FF E3 jmp bx: zero-extended 16-bit target.
                m, row, nxt = run(module, [0x66, 0xFF, 0xE3], {RBX: 0x1122334455667788})
                self.assertEqual((row.width, nxt), (2, 0x7788))
                # 66 C2 08 00: pop 16-bit IP, RSP += 2 + imm16.
                m, row, _ = run(module, [0x66, 0x68, 0x34, 0x12])
                self.assertEqual(m.regs[RSP], module.STACK_TOP - 0x102)
                blob = bytes([0x66, 0xC2, 0x08, 0x00]) + b"\x90" * 16
                nxt = m.step(module.decode(lambda va, count: blob[:count], 0x1000))
                self.assertEqual(nxt, 0x1234)
                self.assertEqual(m.regs[RSP], module.STACK_TOP - 0x100 + 8)

    def test_slice_push_pop_r16(self):
        m, row, _ = run(SLICE, [0x66, 0x50], {RAX: 0x1122334455667788})
        self.assertEqual(row.width, 2)
        self.assertEqual(m.regs[RSP], SLICE.STACK_TOP - 0x102)
        self.assertEqual(m.memory.read(m.regs[RSP], 2), 0x7788)
        m.regs[RCX] = 0xAABBCCDDEEFF0011
        blob = bytes([0x66, 0x59]) + b"\x90" * 16
        m.step(SLICE.decode(lambda va, count: blob[:count], 0x1000))
        self.assertEqual(m.regs[RSP], SLICE.STACK_TOP - 0x100)
        self.assertEqual(m.regs[RCX], 0xAABBCCDDEEFF7788)


if __name__ == "__main__":
    unittest.main()
