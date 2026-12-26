#!/usr/bin/env python3
"""NOT r/m (F7 /2) in two #115 tools.

Both interpreters decode the sibling NEG r/m (F7 /3), but NOT --
the other unary F7 form -- fell through to "unsupported f7 form"
at every width.  NOT mirrors each tool's NEG operand rules
(hip3_disabled_state_codec: 16/32/64-bit, register or memory;
hip3_subrecord_helpers: register-only REX.W) and, unlike NEG,
leaves EFLAGS untouched.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DISABLED = load("hip3_disabled_state_codec_115")
SUBRECORD = load("hip3_subrecord_helpers_115")
MODULES = [DISABLED, SUBRECORD]
U64 = (1 << 64) - 1
SCRATCH = 0x1000_0000


class Image:
    """Minimal stand-in: code at 0x1000, then RET."""

    def __init__(self, code):
        self.code = code + b"\xc3" + b"\x90" * 16
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.code[va - 0x1000:va - 0x1000 + n]


def run(module, code, regs=None, mem=None):
    machine = module.Machine(Image(code), {})
    for idx, val in (regs or {}).items():
        machine.regs[idx] = val & U64
    machine.zf = machine.cf = True
    for addr, size, val in (mem or []):
        machine.store(addr, val & ((1 << size * 8) - 1), size)
    machine.run(0x1000)
    return machine


class NotTest(unittest.TestCase):
    def test_sibling_neg_runs(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("48f7d8"), {0: 0x10})
            self.assertEqual(m.regs[0], (-0x10) & U64, module.__name__)

    def test_not64(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("48f7d0"),
                    {0: 0x0f0f0f0f0f0f0f0f, 1: 0x1234})
            self.assertEqual(m.regs[0], 0xf0f0f0f0f0f0f0f0, module.__name__)
            self.assertEqual(m.regs[1], 0x1234, module.__name__)
            # NOT does not touch EFLAGS, unlike NEG.
            self.assertEqual((m.zf, m.cf), (True, True), module.__name__)
            # Involution: not(not(x)) == x, including 0 and all-ones.
            for val in (0, U64, 1 << 63):
                m = run(module, bytes.fromhex("48f7d0" "48f7d0"), {0: val})
                self.assertEqual(m.regs[0], val, module.__name__)

    def test_not_rex_extended_register(self):
        for module in MODULES:
            # not r14 (REX.W+B, modrm /2 rm=110)
            m = run(module, bytes.fromhex("49f7d6"), {14: 0, 0: 0x77})
            self.assertEqual(m.regs[14], U64, module.__name__)
            self.assertEqual(m.regs[0], 0x77, module.__name__)

    def test_disabled_widths_and_memory(self):
        # not eax: 32-bit result zero-extended above.
        m = run(DISABLED, bytes.fromhex("f7d0"), {0: 0xdeadbeef_0f0f0f0f})
        self.assertEqual(m.regs[0], 0xf0f0f0f0)
        # not ax: upper 48 bits preserved.
        m = run(DISABLED, bytes.fromhex("66f7d0"), {0: 0xdeadbeef_12340f0f})
        self.assertEqual(m.regs[0], 0xdeadbeef_1234f0f0)
        self.assertEqual((m.zf, m.cf), (True, True))
        # not qword [rdx]: memory inverted, neighbours intact.
        m = run(DISABLED, bytes.fromhex("48f712"), {2: SCRATCH},
                mem=[(SCRATCH, 8, 0x0f0f0f0f0f0f0f0f),
                     (SCRATCH + 8, 8, 0x1122334455667788)])
        self.assertEqual(m.load(SCRATCH, 8), 0xf0f0f0f0f0f0f0f0)
        self.assertEqual(m.load(SCRATCH + 8, 8), 0x1122334455667788)
        # not dword [rdx+8]
        m = run(DISABLED, bytes.fromhex("f75208"), {2: SCRATCH},
                mem=[(SCRATCH + 8, 4, 0x0f0f0f0f), (SCRATCH + 12, 4, 0x99)])
        self.assertEqual(m.load(SCRATCH + 8, 4), 0xf0f0f0f0)
        self.assertEqual(m.load(SCRATCH + 12, 4), 0x99)

    def test_subrecord_keeps_neg_restrictions(self):
        # Register-only REX.W, exactly like its NEG: the 32/16-bit
        # and memory forms stay refused rather than widening scope.
        for hexs in ("f7d0", "66f7d0", "48f712"):
            with self.assertRaises(SUBRECORD.Reject, msg=hexs):
                run(SUBRECORD, bytes.fromhex(hexs), {2: SCRATCH},
                    mem=[(SCRATCH, 8, 0x10)])

    def test_neighbours_still_refused(self):
        for module in MODULES:
            # F7 /0 TEST imm, F7 /4 MUL, F7 /6 DIV stay unmodelled,
            # as does the byte form F6 /2 (its NEG sibling is too).
            for hexs in ("48f7c005000000", "48f7e0", "48f7f0", "f6d0"):
                with self.assertRaises(module.Reject, msg=hexs):
                    run(module, bytes.fromhex(hexs), {0: 0x10})


if __name__ == "__main__":
    unittest.main()
