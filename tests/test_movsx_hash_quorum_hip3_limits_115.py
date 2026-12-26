#!/usr/bin/env python3
"""MOVSX r/m8 (0F BE) and r/m16 (0F BF) in two #115 tools.

Both interpreters decode the siblings MOVZX r/m8 (0F B6) and
MOVSXD (REX.W 63), but the sign-extending byte/word forms fell
through to "unsupported opcode 0xfbe / 0xfbf" at every destination
width.  The source width is fixed by the opcode; the destination
width follows 66h (r16, upper bits preserved) / plain (r32,
zero-extended above) / REX.W (r64).  EFLAGS, the source operand
and memory stay untouched, and a legacy high-byte r/m8 source
without REX stays refused, exactly as for MOVZX.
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


MODULES = [load("hash_quorum_state_wire_115"),
           load("hip3_limits_schema_codec_115")]
U64 = (1 << 64) - 1
SCRATCH = 0x1000_0000


class Image:
    """Minimal stand-in: code at 0x1000, then RET."""

    def __init__(self, code):
        self.code = code + b"\xc3" + b"\x90" * 16
        self.cache = {}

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


class MovsxTest(unittest.TestCase):
    def test_siblings_run(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("0fb6c1"), {1: 0x80})
            self.assertEqual(m.regs[0], 0x80, module.__name__)  # movzx eax,cl
            m = run(module, bytes.fromhex("4863c1"), {1: 0xffff8001})
            self.assertEqual(m.regs[0], (-32767) & U64, module.__name__)

    def test_movsx8_widths(self):
        for module in MODULES:
            # movsx eax, cl with cl = 0x80 -> 0xffffff80, junk above cleared
            m = run(module, bytes.fromhex("0fbec1"),
                    {0: 0xdeadbeef_12345678, 1: 0xffffff80})
            self.assertEqual(m.regs[0], 0xffffff80, module.__name__)
            self.assertEqual((m.zf, m.cf), (True, True), module.__name__)
            self.assertEqual(m.regs[1], 0xffffff80)  # source intact
            # movsx rax, cl
            m = run(module, bytes.fromhex("480fbec1"), {1: 0x80})
            self.assertEqual(m.regs[0], (-128) & U64, module.__name__)
            # movsx ax, cl: upper 48 bits preserved
            m = run(module, bytes.fromhex("660fbec1"),
                    {0: 0xdeadbeef_12340000, 1: 0x7f})
            self.assertEqual(m.regs[0], 0xdeadbeef_1234007f, module.__name__)
            m = run(module, bytes.fromhex("660fbec1"),
                    {0: 0xdeadbeef_12340000, 1: 0x80})
            self.assertEqual(m.regs[0], 0xdeadbeef_1234ff80, module.__name__)

    def test_movsx16_widths(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("0fbfc1"),
                    {0: 0xdeadbeef_12345678, 1: 0x12348001})
            self.assertEqual(m.regs[0], 0xffff8001, module.__name__)
            m = run(module, bytes.fromhex("480fbfc1"), {1: 0x8001})
            self.assertEqual(m.regs[0], (-32767) & U64, module.__name__)
            m = run(module, bytes.fromhex("660fbfc1"),
                    {0: 0xdeadbeef_12340000, 1: 0x8001})
            self.assertEqual(m.regs[0], 0xdeadbeef_12348001, module.__name__)
            # positive source sign-extends to itself
            m = run(module, bytes.fromhex("480fbfc1"), {1: 0x7fff})
            self.assertEqual(m.regs[0], 0x7fff, module.__name__)

    def test_rex_extended_regs(self):
        for module in MODULES:
            # movsx r14, r9w (4d 0f bf f1)
            m = run(module, bytes.fromhex("4d0fbff1"), {9: 0x8001})
            self.assertEqual(m.regs[14], (-32767) & U64, module.__name__)
            # movsx eax, bpl (40 0f be c5): REX makes rm=5 BPL, not CH
            m = run(module, bytes.fromhex("400fbec5"), {5: 0x80})
            self.assertEqual(m.regs[0], 0xffffff80, module.__name__)

    def test_memory_sources(self):
        for module in MODULES:
            # movsx eax, byte [rbx]; memory intact
            m = run(module, bytes.fromhex("0fbe03"), {3: SCRATCH},
                    mem=[(SCRATCH, 1, 0x80)])
            self.assertEqual(m.regs[0], 0xffffff80, module.__name__)
            self.assertEqual(m.load(SCRATCH, 1), 0x80, module.__name__)
            # movsx eax, word [rbp-8]
            m = run(module, bytes.fromhex("0fbf45f8"),
                    {5: SCRATCH + 8}, mem=[(SCRATCH, 2, 0x8001)])
            self.assertEqual(m.regs[0], 0xffff8001, module.__name__)
            self.assertEqual(m.load(SCRATCH, 2), 0x8001, module.__name__)

    def test_neighbours_refused(self):
        for module in MODULES:
            # MOVZX r/m16 (0F B7) is a different, still unmodelled form
            with self.assertRaises(module.Reject, msg=module.__name__):
                run(module, bytes.fromhex("0fb7c1"), {1: 0x8001})
            # legacy high-byte source CH without REX (0f be e5)
            with self.assertRaises(module.Reject, msg=module.__name__):
                run(module, bytes.fromhex("0fbee5"), {5: 0x80})


if __name__ == "__main__":
    unittest.main()
