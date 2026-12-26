#!/usr/bin/env python3
"""CRC32 (F2 0F 38 F0/F1) in node #115 evaluators.

Intel SDM: CRC32 accumulates the CRC32C (reflected Castagnoli
polynomial 0x82F63B78) of the r/m8 (F0) or r/m16/32/64 (F1) source
into the low 32 bits of the r32/r64 destination, consuming source
bytes low byte first; the flags are not affected and a 64-bit
destination is zero-extended above bit 31. Both tools decoded the
sibling POPCNT (F3 0F B8) but refused f2 0f 38 f0 c1
(crc32 %cl,%eax) as undecodable. The bare 0F 38 F0/F1 forms are
MOVBE and stay refused, as does the F3 form.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _m = types.ModuleType(_name)
    _m.sections = _m.eh_frame_records = None
    sys.modules.setdefault(_name, _m)
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOLS = (load("transport_hpack_decode_115"), load("transport_hpack_encode_115"))


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def run(mod, hexcode, regs=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    for index, value in (regs or {}).items():
        mach.regs[index] = value
    row = mod.decode(mach.read_code, 0x1000)
    return mach, mach.step(row)


class Crc32(unittest.TestCase):
    def test_byte_and_dword_vectors(self):
        for mod in TOOLS:
            # One byte 0x31 ('1') from an all-ones seed, and the
            # dword '1234' consumed low byte first.
            mach, nxt = run(mod, "f20f38f0c1",
                            regs={0: 0xFFFFFFFF, 1: 0xFFFFFF31})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.regs[0], 0x6F0A661C)
            self.assertEqual(mach.regs[1], 0xFFFFFF31)
            mach, _ = run(mod, "f20f38f1c1",
                          regs={0: 0xFFFFFFFF, 1: 0x34333231})
            self.assertEqual(mach.regs[0], 0x09C50B11)
            # Chaining the byte form over "123456789" from an
            # all-ones seed gives the CRC32C check value once the
            # final complement is applied.
            crc = 0xFFFFFFFF
            for byte in b"123456789":
                mach, _ = run(mod, "f20f38f0c1", regs={0: crc, 1: byte})
                crc = mach.regs[0]
            self.assertEqual(crc ^ 0xFFFFFFFF, 0xE3069283)

    def test_widths_memory_and_extended_registers(self):
        for mod in TOOLS:
            # 66 selects a 16-bit source ('12' from a zero seed)
            # while the destination stays 32-bit and zero-extends;
            # source bits above bit 15 are ignored.
            mach, nxt = run(mod, "66f20f38f1c1",
                            regs={0: 0x1234567800000000, 1: 0xFFFF3231})
            self.assertEqual(nxt, 0x1006)
            self.assertEqual(mach.regs[0], 0x8234B3B2)
            # REX.W reads a 64-bit source ('12345678') and zeroes
            # the destination above bit 31; 66 is then ignored.
            mach, _ = run(mod, "f2480f38f1c1",
                          regs={0: 0xFFFFFFFFFFFFFFFF, 1: 0x3837363534333231})
            self.assertEqual(mach.regs[0], 0x9F787F65)
            mach, _ = run(mod, "66f2480f38f1c1",
                          regs={0: 0xFFFFFFFFFFFFFFFF, 1: 0x3837363534333231})
            self.assertEqual(mach.regs[0], 0x9F787F65)
            # A redundant 66 on the byte form still reads one byte.
            mach, _ = run(mod, "66f20f38f0c1",
                          regs={0: 0xFFFFFFFF, 1: 0x31})
            self.assertEqual(mach.regs[0], 0x6F0A661C)
            # Memory sources, byte and dword.
            for hexcode, size, value, want in (
                    ("f20f38f008", 1, 0x31, 0x6F0A661C),
                    ("f20f38f108", 4, 0x34333231, 0x09C50B11)):
                code = bytes.fromhex(hexcode) + b"\x90" * 16
                mach = mod.Machine(FakeImage(code))
                mach.memory.write(mod.HEAP_BASE, size, value)
                mach.regs[0] = mod.HEAP_BASE
                mach.regs[1] = 0xFFFFFFFF
                mach.step(mod.decode(mach.read_code, 0x1000))
                self.assertEqual(mach.regs[1], want)
            # REX.R destination, REX.B byte source, and the legacy
            # high-byte source AH (no REX byte present).
            mach, _ = run(mod, "f2440f38f1c1",
                           regs={8: 0xFFFFFFFF, 1: 0x34333231})
            self.assertEqual(mach.regs[8], 0x09C50B11)
            mach, _ = run(mod, "f2410f38f0d0",
                           regs={2: 0xFFFFFFFF, 8: 0x31})
            self.assertEqual(mach.regs[2], 0x6F0A661C)
            mach, _ = run(mod, "f20f38f0cc",
                           regs={1: 0xFFFFFFFF, 0: 0x3100})
            self.assertEqual(mach.regs[1], 0x6F0A661C)

    def test_flags_sibling_and_refused_forms(self):
        for mod in TOOLS:
            code = bytes.fromhex("f20f38f0c1") + b"\x90" * 16
            mach = mod.Machine(FakeImage(code))
            mach.regs[0] = 0xFFFFFFFF
            mach.regs[1] = 0x31
            mach.cf = mach.of = mach.sf = mach.pf = mach.zf = True
            mach.step(mod.decode(mach.read_code, 0x1000))
            self.assertTrue(mach.cf and mach.of and mach.sf
                            and mach.pf and mach.zf)
            mach, _ = run(mod, "f30fb8c1", regs={1: 0b101101})  # popcnt
            self.assertEqual(mach.regs[0], 4)
            mach, _ = run(mod, "0fbcc1", regs={1: 0b101000})  # bsf
            self.assertEqual(mach.regs[0], 3)
            # Bare forms are MOVBE, F3 is not CRC32, and other
            # 0F 38 opcodes stay undecodable.
            for bad in ("0f38f0c1", "0f38f1c1", "f30f38f0c1",
                        "f2f30f38f0c1", "f20f38f2c1"):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, regs={1: 1})


if __name__ == "__main__":
    unittest.main()
