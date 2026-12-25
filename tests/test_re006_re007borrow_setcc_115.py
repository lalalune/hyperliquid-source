#!/usr/bin/env python3
"""SETcc (0F 90-9F) in the re006/re007-borrow #115 interpreters.

Both decoders modelled the Jcc conditions and kept ZF/CF/SF/OF, but
had no 0F 90-9F arm, so `0f 94 c0` (sete al) fell through to
"unsupported opcode".  Every SETcc condition except parity reads
only those four flags; the parity forms (0F 9A/9B) need PF, which
neither machine keeps, and still fail closed.  The destination is a
single byte: upper register bits survive, and a legacy high-byte
register (AH/CH/DH/BH, no REX) is refused like the existing mov arm.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _stub = types.ModuleType(_name)
    _stub.sections = lambda blob: []
    _stub.eh_frame_records = lambda blob: []
    sys.modules.setdefault(_name, _stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODS = (load("re006_tif_codec_115"), load("re007_borrow_lend_codec_115"))
CODE = 0x1000
PRESET = 0xAABBCCDDEEFF0011


class Image:
    def __init__(self, code):
        self.raw = bytes(code)
        self.cache = {}

    def read(self, va, n):
        chunk = self.raw[va - CODE:va - CODE + n] if va >= CODE else b""
        return chunk + b"\x90" * (n - len(chunk))


def run(mod, code, flags, regs=None):
    machine = mod.Machine(Image(bytes(code) + b"\xc3"), {})
    machine.regs[0] = PRESET
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.zf, machine.cf, machine.sf, machine.of = flags
    machine.run(CODE)
    return machine


class SetccTest(unittest.TestCase):
    def check(self, code, flags, want_low, regs=None):
        for mod in MODS:
            machine = run(mod, code, flags, regs)
            self.assertEqual(machine.regs[0], (PRESET & ~0xFF) | want_low)
            self.assertEqual(
                (machine.zf, machine.cf, machine.sf, machine.of), flags)

    def test_sete_and_setne(self):
        self.check(b"\x0f\x94\xc0", (True, False, False, False), 1)
        self.check(b"\x0f\x94\xc0", (False, False, False, False), 0)
        self.check(b"\x0f\x95\xc0", (False, True, True, True), 1)

    def test_carry_conditions(self):
        # setb / setae / setbe / seta on CF,ZF
        self.check(b"\x0f\x92\xc0", (False, True, False, False), 1)
        self.check(b"\x0f\x93\xc0", (False, True, False, False), 0)
        self.check(b"\x0f\x96\xc0", (True, False, False, False), 1)
        self.check(b"\x0f\x97\xc0", (True, False, False, False), 0)
        self.check(b"\x0f\x97\xc0", (False, False, False, False), 1)

    def test_signed_conditions(self):
        # setl: SF != OF; setle adds ZF; setg is the complement
        self.check(b"\x0f\x9c\xc0", (False, False, True, False), 1)
        self.check(b"\x0f\x9c\xc0", (False, False, True, True), 0)
        self.check(b"\x0f\x9e\xc0", (True, False, True, True), 1)
        self.check(b"\x0f\x9f\xc0", (False, False, False, False), 1)
        self.check(b"\x0f\x9d\xc0", (False, False, True, True), 1)

    def test_overflow_and_sign(self):
        self.check(b"\x0f\x90\xc0", (False, False, False, True), 1)
        self.check(b"\x0f\x91\xc0", (False, False, False, True), 0)
        self.check(b"\x0f\x98\xc0", (False, False, True, False), 1)
        self.check(b"\x0f\x99\xc0", (False, False, True, False), 0)

    def test_memory_destination(self):
        # sete byte [rbx]; only that byte is written
        for mod in MODS:
            machine = mod.Machine(Image(b"\x0f\x94\x03\xc3"), {})
            machine.regs[3] = 0x20000000
            machine.mem[0x20000000] = 0xFF
            machine.mem[0x20000001] = 0xAB
            machine.zf = False
            machine.run(CODE)
            self.assertEqual(machine.mem[0x20000000], 0)
            self.assertEqual(machine.mem[0x20000001], 0xAB)

    def test_rex_extended_destination(self):
        # sete r8b (41 0f 94 c0): REX.B extends the r/m register
        for mod in MODS:
            machine = run(mod, b"\x41\x0f\x94\xc0",
                          (True, False, False, False), {8: PRESET})
            self.assertEqual(machine.regs[8], (PRESET & ~0xFF) | 1)

    def test_parity_and_high_byte_fail_closed(self):
        for code in (b"\x0f\x9a\xc0", b"\x0f\x9b\xc0", b"\x0f\x94\xc4"):
            for mod in MODS:
                with self.assertRaises(mod.Reject):
                    run(mod, code, (True, False, False, False))


if __name__ == "__main__":
    unittest.main()
