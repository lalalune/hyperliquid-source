#!/usr/bin/env python3
"""REX.B turns mod=00 r/m=101 (and SIB base=101) into r13, not RIP/no-base (#115).

Both interpreters decoded the already-supported MOV r64, r/m64 form but
ignored REX.B for the two special base encodings: 49 8b 05 was read as
RIP+disp32 and 49 8b 04 0d as index+disp32, consuming four phantom
displacement bytes.  Hardware reads [r13] / [r13+rcx] with no
displacement.  The unextended RIP-relative and SIB no-base controls
must keep their disp32.
"""
import pathlib
import sys
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda data: []))
import action_router_115 as router  # noqa: E402
import action_tag_tables_115 as tag  # noqa: E402

CODE, DATA = 0x10000, 0x50000


class Image:
    def __init__(self, code):
        self.code = code + b"\x00" * 16

    def byte(self, va):
        return self.code[va - CODE]

    def read(self, va, n):
        return bytes(self.byte(va + i) for i in range(n))


def run_router(code):
    emu = router.Emu(Image(code), 0, 0, [], (0x60000, 0x60100, 0x60200, 0x60300))
    emu.rip = CODE
    emu.r[13], emu.r[1] = DATA, 0x10
    emu.w64(DATA, 0x1111)
    emu.w64(DATA + 0x10, 0x2222)
    emu.w64(CODE + 7, 0x3333)
    emu.step()
    return emu.r[0], emu.rip - CODE


def run_tag(code):
    mem = tag.Mem(Image(code))
    mem.add(DATA, 0x100)
    mem.w(DATA, 8, 0x1111)
    mem.w(DATA + 0x10, 8, 0x2222)
    mem.add(CODE, 0x100)
    mem.w(CODE + 7, 8, 0x3333)
    emu = tag.Emu(mem)
    emu.rip = CODE
    emu.r[13], emu.r[1] = DATA, 0x10
    emu.step()
    return emu.r[0], emu.rip - CODE


class RexbR13Modrm(unittest.TestCase):
    def check(self, code, expected):
        for run in (run_router, run_tag):
            with self.subTest(run=run.__name__, code=code.hex()):
                self.assertEqual(run(code), expected)

    def test_rexb_rm101_is_r13_not_rip(self):
        # 49 8b 05: mov rax, [r13]; trailing zeros are not a disp32.
        self.check(bytes([0x49, 0x8B, 0x05, 0, 0, 0, 0]), (0x1111, 3))

    def test_rexb_sib_base101_is_r13_not_no_base(self):
        # 49 8b 04 0d: mov rax, [r13 + rcx].
        self.check(bytes([0x49, 0x8B, 0x04, 0x0D, 0, 0, 0, 0]), (0x2222, 4))

    def test_unextended_rip_relative_control(self):
        # 48 8b 05 00000000: mov rax, [rip + 7].
        self.check(bytes([0x48, 0x8B, 0x05, 0, 0, 0, 0]), (0x3333, 7))


if __name__ == "__main__":
    unittest.main()
