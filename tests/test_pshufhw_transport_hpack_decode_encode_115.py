#!/usr/bin/env python3
"""PSHUFHW (F3 0F 70) in node #115 evaluators.

Intel SDM: PSHUFHW shuffles the four high words of the source xmm/m128
operand into the high quadword of the destination under imm8 (two bits
per lane) and copies the low quadword unchanged. Both tools decoded
the siblings PSHUFD (66 0F 70) and PSHUFLW (F2 0F 70) but refused
f3 0f 70 c1 1b as undecodable. The bare 0F 70 form is the MMX PSHUFW
and stays refused.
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
SRC = sum((0x1111 * (i + 1)) << (16 * i) for i in range(8))


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def run(mod, hexcode, xmm=None, heap=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    for index, value in (xmm or {}).items():
        mach.xmm[index] = value
    if heap is not None:
        mach.regs[0] = mod.HEAP_BASE
        mach.memory.heap[:16] = heap.to_bytes(16, "little")
    row = mod.decode(mach.read_code, 0x1000)
    return mach, mach.step(row)


class Pshufhw(unittest.TestCase):
    def test_reverse_high_words_low_copied(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "f30f70c11b", xmm={1: SRC})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[0], 0x55556666777788884444333322221111)

    def test_identity_and_broadcast_selectors(self):
        for mod in TOOLS:
            mach, _ = run(mod, "f30f70c1e4", xmm={1: SRC})
            self.assertEqual(mach.xmm[0], SRC)
            mach, _ = run(mod, "f30f70c100", xmm={1: SRC})
            self.assertEqual(mach.xmm[0], 0x55555555555555554444333322221111)

    def test_m128_source_and_extended_dest(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "f30f70001b", heap=SRC)
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[0], 0x55556666777788884444333322221111)
            mach, nxt = run(mod, "f3440f70c11b", xmm={1: SRC})
            self.assertEqual(nxt, 0x1006)
            self.assertEqual(mach.xmm[8], 0x55556666777788884444333322221111)

    def test_siblings_and_bare_mmx_form(self):
        for mod in TOOLS:
            mach, _ = run(mod, "660f70c11b", xmm={1: SRC})
            self.assertEqual(mach.xmm[0], 0x22221111444433336666555588887777)
            mach, _ = run(mod, "f20f70c11b", xmm={1: SRC})
            self.assertEqual(mach.xmm[0], 0x88887777666655551111222233334444)
            with self.assertRaises(mod.EvidenceError):
                run(mod, "0f70c11b", xmm={1: SRC})


if __name__ == "__main__":
    unittest.main()
