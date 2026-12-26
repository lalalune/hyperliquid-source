#!/usr/bin/env python3
"""ENTER (0xC8) in the ledger interpreters (#115).

Both ledger tools decoded RET (0xC3) and PUSH/POP r64 but refused the
frame-building sibling outright ("unlisted opcode c8"): ENTER imm16,
imm8 pushes RBP, for a nonzero nesting level (imm8 & 31) copies the
enclosing display entries and pushes the new frame pointer, then sets
RBP to the frame and RSP to frame - imm16. The 66h form pushes/moves
only BP/SP. Flags are untouched.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("ledger_maps_115"), load("ledger_push_115")]
VA = 0x1000
SAVED_RBP = 0x1122334455667788
DISPLAY = 0xaaaabbbbccccdddd


def run(module, hexbytes, rsp_off=0x80, rbp=SAVED_RBP, seed=()):
    code = bytes.fromhex(hexbytes)
    insns, i = [], 0
    while i < len(code):
        ins = module.decode_one(code, i, VA + i)
        insns.append(ins)
        i += ins.size
    machine = module.Machine(None, insns)
    arena = machine.arena(0x1000, strict=False)
    for off, val in seed:
        machine.store(arena.base + off, 8, val)
    machine.regs[4] = arena.base + rsp_off
    machine.regs[5] = rbp(arena.base) if callable(rbp) else rbp
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = True
    machine.run(VA)
    return insns, machine, arena.base


class EnterLedger(unittest.TestCase):
    def test_enter_level0(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # enter $0x10,$0; ret
                insns, m, base = run(module, "c8100000c3")
                self.assertEqual([(i.op, i.width, i.size) for i in insns],
                                 [("enter", 64, 4), ("ret", 32, 1)])
                self.assertEqual(insns[0].ops, (("i", 0x10), ("i", 0)))
                self.assertEqual(m.load(base + 0x78, 8), SAVED_RBP)
                self.assertEqual(m.regs[5], base + 0x78)
                # rsp = frame-0x10 = base+0x68; ret pops 8 more.
                self.assertEqual(m.regs[4], base + 0x70)
                self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)

    def test_enter_level1_pushes_frame_pointer(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # enter $8,$1; ret -- also via level byte 0x21 (33 & 31).
                for code in ("c8080001c3", "c8080021c3"):
                    insns, m, base = run(module, code)
                    self.assertEqual(insns[0].ops, (("i", 8), ("i", 1)))
                    self.assertEqual(m.load(base + 0x78, 8), SAVED_RBP)
                    self.assertEqual(m.load(base + 0x70, 8), base + 0x78)
                    self.assertEqual(m.regs[5], base + 0x78)
                    # rsp = below the frame-pointer push (0x70) - 8;
                    # ret pops 8 more.
                    self.assertEqual(m.regs[4], base + 0x70)

    def test_enter_level2_copies_display_entry(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # rbp = base+0x40 with a display entry at base+0x38.
                insns, m, base = run(
                    module, "c8000002c3",
                    rbp=lambda b: b + 0x40, seed=((0x38, DISPLAY),))
                self.assertEqual(insns[0].ops, (("i", 0), ("i", 2)))
                self.assertEqual(m.load(base + 0x78, 8), base + 0x40)
                self.assertEqual(m.load(base + 0x70, 8), DISPLAY)
                self.assertEqual(m.load(base + 0x68, 8), base + 0x78)
                self.assertEqual(m.regs[5], base + 0x78)
                # rsp stays below the display pushes; ret pops 8.
                self.assertEqual(m.regs[4], base + 0x70)

    def test_enter16_and_unsigned_size(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 66 enter $4,$0; ret -- only BP/SP move, uppers kept.
                insns, m, base = run(
                    module, "66c8040000c3",
                    rbp=0xbbbb000000000000 | 0x1234)
                self.assertEqual((insns[0].op, insns[0].width, insns[0].size),
                                 ("enter", 16, 5))
                self.assertEqual(m.load(base + 0x7e, 2), 0x1234)
                self.assertEqual(m.regs[5], 0xbbbb000000000000 | 0x7e)
                self.assertEqual(m.regs[4], base + 0x7a + 8)
                # imm16 is an unsigned frame size, not sign-extended.
                ins = module.decode_one(bytes.fromhex("c8008000"), 0, VA)
                self.assertEqual(ins.ops, (("i", 0x8000), ("i", 0)))


if __name__ == "__main__":
    unittest.main()
