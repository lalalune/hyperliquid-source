"""66h PUSH/POP r16 stack width for the re007-margin / re015-chain pair.

Real x86-64 encodings, run through each tool's own decoder/interpreter:
- 66 50 66 5b  push ax; pop bx  (2-byte slot, pop preserves upper bits)
- 66 41 51     push r9w         (decode width 2)
- 66 48 50 5b  push rax; pop rbx (REX.W wins over 66h: 8-byte slot)
- 50 5b        push rax; pop rbx control
- 54 5b        push rsp stores the pre-decrement value
- 66 54 66 5b  push sp; pop bx at 16-bit width
"""
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))

import re007_margin_mode_codec_115  # noqa: E402
import re015_chain_codec_115  # noqa: E402

MODULES = (re007_margin_mode_codec_115, re015_chain_codec_115)
RAX, RBX, RSP = 0, 3, 4
BASE = 0x1000


class FakeImage:
    """Minimal image: code bytes at BASE, decode cache for the margin tool."""

    def __init__(self, code):
        self.code = code + b"\x00" * 32
        self.cache = {}

    def read(self, va, n):
        off = va - BASE
        if off < 0:
            raise ValueError("read below code base")
        return self.code[off:off + n].ljust(n, b"\x00")


def decode(module, code_hex):
    return module.decode(FakeImage(bytes.fromhex(code_hex)), BASE)


def run(module, code_hex, regs=None):
    m = object.__new__(module.Machine)
    m.image = FakeImage(bytes.fromhex(code_hex))
    m.stubs = {}
    m.regs = {n: 0 for n in range(16)}
    m.xmm = {n: 0 for n in range(16)}
    m.mem = {}
    m.zf = m.cf = m.sf = m.of = False
    m.calls = []
    m.trace = []
    for reg, value in (regs or {}).items():
        m.regs[reg] = value
    m.run(BASE)
    return m


class PushPopR16Tests(unittest.TestCase):
    def test_decode_widths(self):
        for module in MODULES:
            with self.subTest(mod=module.__name__):
                row = decode(module, "6650")
                self.assertEqual((row.op, row.size), ("push", 2))
                row = decode(module, "6658")
                self.assertEqual((row.op, row.size), ("pop", 2))
                row = decode(module, "664151")
                self.assertEqual((row.op, row.size, row.reg), ("push", 2, 9))
                row = decode(module, "664850")
                self.assertEqual((row.op, row.size), ("push", 8))
                row = decode(module, "50")
                self.assertEqual((row.op, row.size), ("push", 8))
                row = decode(module, "58")
                self.assertEqual((row.op, row.size), ("pop", 8))

    def test_push_ax_pop_bx_16bit(self):
        for module in MODULES:
            with self.subTest(mod=module.__name__):
                m = run(module, "6650665bc3",
                        {RAX: 0x1122334455667788, RBX: 0xAABBCCDDEEFF1234})
                self.assertEqual(m.regs[RBX], 0xAABBCCDDEEFF7788)
                self.assertEqual(m.regs[RSP], module.STACK_TOP)

    def test_rex_w_wins_over_opsize(self):
        for module in MODULES:
            with self.subTest(mod=module.__name__):
                m = run(module, "6648505bc3",
                        {RAX: 0x1122334455667788, RBX: 0xAABBCCDDEEFF1234})
                self.assertEqual(m.regs[RBX], 0x1122334455667788)
                self.assertEqual(m.regs[RSP], module.STACK_TOP)

    def test_push_pop_rax_control(self):
        for module in MODULES:
            with self.subTest(mod=module.__name__):
                m = run(module, "505bc3",
                        {RAX: 0x1122334455667788, RBX: 0})
                self.assertEqual(m.regs[RBX], 0x1122334455667788)
                self.assertEqual(m.regs[RSP], module.STACK_TOP)

    def test_push_rsp_pre_decrement(self):
        for module in MODULES:
            with self.subTest(mod=module.__name__):
                m = run(module, "545bc3", {RBX: 0})
                # run() leaves rsp at STACK_TOP - 8 (sentinel slot) at entry.
                self.assertEqual(m.regs[RBX], module.STACK_TOP - 8)
                self.assertEqual(m.regs[RSP], module.STACK_TOP)

    def test_push_sp_16bit(self):
        for module in MODULES:
            with self.subTest(mod=module.__name__):
                m = run(module, "6654665bc3", {RBX: 0xAABBCCDDEEFF1234})
                self.assertEqual(m.regs[RBX],
                                 0xAABBCCDDEEFF0000 | ((module.STACK_TOP - 8) & 0xFFFF))
                self.assertEqual(m.regs[RSP], module.STACK_TOP)


if __name__ == "__main__":
    unittest.main()
