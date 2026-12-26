#!/usr/bin/env python3
"""MOVNTDQA (66 0F 38 2A) in node #115 evaluators.

Intel SDM: MOVNTDQA loads a 128-bit double quadword from an aligned
memory source into the destination XMM register (non-temporal hint;
the value loaded is the full m128). There is no register-source form:
mod=3 is #UD, and the bare/F2/F3 forms are invalid. Both tools decoded
the sibling aligned load 66 0F 6F (movdqa) but refused
66 0f 38 2a 08 (movntdqa (%rax),%xmm1) as undecodable.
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


TOOLS = (load("vaults_transfer_wrappers_115"), load("twap_slice_115"))


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def run(mod, hexcode, mem=None, regs=None, xmm=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    for addr, value in (mem or {}).items():
        mach.memory.write(addr, 16, value)
    for index, value in (regs or {}).items():
        mach.regs[index] = value
    for index, value in (xmm or {}).items():
        mach.xmm[index] = value
    row = mod.decode(mach.read_code, 0x1000)
    return mach, mach.step(row)


class Movntdqa(unittest.TestCase):
    def test_loads_full_m128(self):
        for mod in TOOLS:
            value = 0x0123456789ABCDEFFEDCBA9876543210
            mach, nxt = run(mod, "660f382a08",
                            mem={mod.HEAP_BASE: value},
                            regs={0: mod.HEAP_BASE},
                            xmm={1: (1 << 128) - 1})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.xmm[1], value)
            # Displacement form: movntdqa 0x10(%rax),%xmm2
            mach, nxt = run(mod, "660f382a5010",
                            mem={mod.HEAP_BASE + 0x10: value ^ (1 << 127)},
                            regs={0: mod.HEAP_BASE})
            self.assertEqual(nxt, 0x1006)
            self.assertEqual(mach.xmm[2], value ^ (1 << 127))

    def test_extended_registers(self):
        for mod in TOOLS:
            value = 0xA5A5A5A5A5A5A5A55A5A5A5A5A5A5A5A
            # REX.R: movntdqa (%rax),%xmm9
            mach, nxt = run(mod, "66440f382a08",
                            mem={mod.HEAP_BASE: value},
                            regs={0: mod.HEAP_BASE})
            self.assertEqual(nxt, 0x1006)
            self.assertEqual(mach.xmm[9], value)
            # REX.B: movntdqa 0x8(%r8),%xmm0
            mach, _ = run(mod, "66410f382a4008",
                          mem={mod.HEAP_BASE + 8: value},
                          regs={8: mod.HEAP_BASE})
            self.assertEqual(mach.xmm[0], value)

    def test_sibling_and_refused_forms(self):
        for mod in TOOLS:
            value = 0x0F1E2D3C4B5A69788796A5B4C3D2E1F0
            # Sibling aligned load still works: movdqa (%rax),%xmm1
            mach, _ = run(mod, "660f6f08",
                          mem={mod.HEAP_BASE: value},
                          regs={0: mod.HEAP_BASE})
            self.assertEqual(mach.xmm[1], value)
            for bad in ("0f382a08",        # bare: (bad)
                        "f2660f382a08",    # F2 form invalid
                        "f3660f382a08",    # F3 form invalid
                        "660f382ac1",      # mod=3 register source: #UD
                        "660f382b08"):     # neighbouring opcode untouched
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, mem={mod.HEAP_BASE: value},
                        regs={0: mod.HEAP_BASE})


if __name__ == "__main__":
    unittest.main()
