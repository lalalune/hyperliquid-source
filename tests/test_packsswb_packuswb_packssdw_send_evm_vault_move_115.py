#!/usr/bin/env python3
"""PACKSSWB/PACKUSWB/PACKSSDW (66 0F 63/67/6B) in node #115 evaluators.

Intel SDM: PACKSSWB packs eight signed words from the destination
and eight from the source into sixteen signed bytes with saturation
to [-128, 127]; PACKUSWB saturates the same signed words to
unsigned bytes [0, 255]; PACKSSDW packs four signed dwords from
each operand into eight signed words saturated to [-32768, 32767].
Both tools decoded the sibling PUNPCKLBW (66 0F 60) but refused
66 0f 63 c1 / 66 0f 67 c1 / 66 0f 6b c1 as "unsupported opcode".
The bare MMX form (0F 63 without 66) and the F2/F3-prefixed forms
are #UD in the xmm encoding and stay refused.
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


TOOLS = (load("send_to_evm_data_json_115"), load("vault_move_115"))


def words(values):
    return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(values))


def dwords(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


class FakeImage:
    def __init__(self, code):
        self._code = code

    def code(self, va, count):
        return self._code[:count]


def run(mod, hexcode, xmm=None, regs=None, region=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    for index, value in (xmm or {}).items():
        mach.xmm[index] = value
    for index, value in (regs or {}).items():
        mach.regs[index] = value
    if region is not None:
        base, content = region
        mach.add_region(base, 0x100, content)
    nxt = mach.step(0x1000)
    return mach, nxt


# Destination words exercise both saturation rails and in-range values.
DST_W = [0, 127, 128, 32767, -1, -128, -129, -32768]
SRC_W = [1, -2, 255, 256, -255, 100, -100, 42]
DST_D = [0, 32767, 32768, -32769]
SRC_D = [2147483647, -2147483648, -1, 12345]


class PackSaturate(unittest.TestCase):
    def test_packsswb_signed_saturation(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "660f63c1",
                            xmm={0: words(DST_W), 1: words(SRC_W)})
            self.assertEqual(nxt, 0x1004)
            expect = bytes(v & 0xFF for v in
                           (0, 127, 127, 127, -1, -128, -128, -128,
                            1, -2, 127, 127, -128, 100, -100, 42))
            self.assertEqual(mach.xmm[0], int.from_bytes(expect, "little"))

    def test_packuswb_unsigned_saturation(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "660f67c1",
                            xmm={0: words(DST_W), 1: words(SRC_W)})
            self.assertEqual(nxt, 0x1004)
            expect = bytes((0, 127, 128, 255, 0, 0, 0, 0,
                            1, 0, 255, 255, 0, 100, 0, 42))
            self.assertEqual(mach.xmm[0], int.from_bytes(expect, "little"))

    def test_packssdw_signed_saturation(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "660f6bc1",
                            xmm={0: dwords(DST_D), 1: dwords(SRC_D)})
            self.assertEqual(nxt, 0x1004)
            expect = b"".join((v & 0xFFFF).to_bytes(2, "little") for v in
                              (0, 32767, 32767, -32768,
                               32767, -32768, -1, 12345))
            self.assertEqual(mach.xmm[0], int.from_bytes(expect, "little"))

    def test_memory_extended_and_ud_forms(self):
        for mod in TOOLS:
            # 66 0f 63 00: packsswb (%rax), %xmm0, aligned m128 source.
            src = words(SRC_W).to_bytes(16, "little")
            mach, _ = run(mod, "660f6300", xmm={0: words(DST_W)},
                          regs={0: 0x2000}, region=(0x2000, src))
            expect = bytes(v & 0xFF for v in
                           (0, 127, 127, 127, -1, -128, -128, -128,
                            1, -2, 127, 127, -128, 100, -100, 42))
            self.assertEqual(mach.xmm[0], int.from_bytes(expect, "little"))
            # 66 44 0f 63 c1: packsswb %xmm1, %xmm8 (REX.R).
            mach, nxt = run(mod, "66440f63c1",
                            xmm={8: words(DST_W), 1: words(SRC_W)})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[8], int.from_bytes(expect, "little"))
            # Sibling punpcklbw still decodes and executes.
            mach, _ = run(mod, "660f60c1",
                          xmm={0: 0x0807060504030201, 1: 0x1817161514131211})
            self.assertEqual(
                mach.xmm[0],
                int.from_bytes(bytes((1, 0x11, 2, 0x12, 3, 0x13, 4, 0x14,
                                      5, 0x15, 6, 0x16, 7, 0x17, 8, 0x18)),
                               "little"))
            for hexcode in ("0f63c1",        # bare MMX form, no 66
                            "f3660f63c1",    # F3 #UD
                            "f2660f67c1",    # F2 #UD
                            "f3660f6bc1"):   # F3 #UD
                with self.assertRaises(mod.ToolError, msg=hexcode):
                    run(mod, hexcode, xmm={0: words(DST_W), 1: words(SRC_W)})


if __name__ == "__main__":
    unittest.main()
