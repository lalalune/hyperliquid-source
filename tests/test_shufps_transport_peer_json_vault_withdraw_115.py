#!/usr/bin/env python3
"""SHUFPS (0F C6) in node #115 evaluators.

Intel SDM: SHUFPS selects the low two dwords of the destination from
the destination itself and the high two dwords from the source xmm/m128
operand, two imm8 bits per lane. Both tools decoded the sibling SHUFPD
(66 0F C6) but refused 0f c6 c1 1b as undecodable. The F2/F3 forms are
#UD and stay refused.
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


TOOLS = (load("transport_peer_json_115"), load("vault_withdraw_gate_115"))
DST = 0xA3A3A3A3A2A2A2A2A1A1A1A1A0A0A0A0
SRC = 0xB3B3B3B3B2B2B2B2B1B1B1B1B0B0B0B0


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


class Shufps(unittest.TestCase):
    def test_lane_selectors(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "0fc6c11b", xmm={0: DST, 1: SRC})
            self.assertEqual(nxt, 0x1004)
            self.assertEqual(mach.xmm[0], 0xB0B0B0B0B1B1B1B1A2A2A2A2A3A3A3A3)
            mach, _ = run(mod, "0fc6c1e4", xmm={0: DST, 1: SRC})
            self.assertEqual(mach.xmm[0], 0xB3B3B3B3B2B2B2B2A1A1A1A1A0A0A0A0)
            mach, _ = run(mod, "0fc6c100", xmm={0: DST, 1: SRC})
            self.assertEqual(mach.xmm[0], 0xB0B0B0B0B0B0B0B0A0A0A0A0A0A0A0A0)

    def test_m128_source_and_extended_dest(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "0fc6001b", xmm={0: DST}, heap=SRC)
            self.assertEqual(nxt, 0x1004)
            self.assertEqual(mach.xmm[0], 0xB0B0B0B0B1B1B1B1A2A2A2A2A3A3A3A3)
            mach, nxt = run(mod, "440fc6c11b", xmm={8: DST, 1: SRC})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[8], 0xB0B0B0B0B1B1B1B1A2A2A2A2A3A3A3A3)

    def test_shufpd_sibling_and_ud_prefixes(self):
        for mod in TOOLS:
            mach, _ = run(mod, "660fc6c101", xmm={0: DST, 1: SRC})
            self.assertEqual(mach.xmm[0], 0xB1B1B1B1B0B0B0B0A3A3A3A3A2A2A2A2)
            for bad in ("f30fc6c11b", "f20fc6c11b"):
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, xmm={0: DST, 1: SRC})


if __name__ == "__main__":
    unittest.main()
