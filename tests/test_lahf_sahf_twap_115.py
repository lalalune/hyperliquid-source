#!/usr/bin/env python3
"""LAHF/SAHF (9F/9E) in the node #115 TWAP evaluators.

Intel SDM: LAHF loads AH with SF:ZF:0:AF:0:PF:1:CF from EFLAGS;
SAHF loads SF/ZF/AF/PF/CF from AH (OF is untouched by both).  Both
tools used to raise "undecodable opcode 0x9f"/"0x9e" even though they
already model PUSHF/POPF and every flag LAHF/SAHF move (AF reads as
0, exactly as in their PUSHF).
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


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("twap_advance_115"), load("twap_finish_115")]


def run(module, hexcode, rax=0, flags=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = module.decode(lambda va, n: code[:n], 0x1000)
    mach = module.Machine.__new__(module.Machine)
    mach.regs = [0] * 16
    mach.regs[0] = rax
    mach.xmm = [0] * 16
    mach.cf = mach.zf = mach.sf = mach.of = mach.pf = False
    for name, value in (flags or {}).items():
        setattr(mach, name, value)
    mach.step(row)
    return row, mach


class LahfSahf(unittest.TestCase):
    def test_lahf_loads_ah_and_preserves_rest(self):
        for module in MODULES:
            # SF=1 ZF=0 PF=1 CF=1 -> AH = 1000_0111b = 0x87; AL and the
            # upper bytes of RAX survive, flags themselves unchanged.
            row, mach = run(module, "9f", rax=0x1122334455667788,
                            flags={"sf": True, "pf": True, "cf": True,
                                   "of": True})
            self.assertEqual((row.op, row.size), ("lahf", 1), module.__name__)
            self.assertEqual(mach.regs[0], 0x1122334455668788, module.__name__)
            self.assertTrue(mach.sf and mach.pf and mach.cf and mach.of)
            self.assertFalse(mach.zf)

    def test_lahf_all_clear_and_prefixed_forms(self):
        for module in MODULES:
            # Only the reserved 1 bit: AH = 0x02.
            _, mach = run(module, "9f", rax=0xFF00)
            self.assertEqual(mach.regs[0], 0x0200, module.__name__)
            # 66/REX prefixes are inert but count toward the size.
            row, mach = run(module, "669f", flags={"zf": True})
            self.assertEqual((row.op, row.size), ("lahf", 2), module.__name__)
            self.assertEqual(mach.regs[0] >> 8 & 0xFF, 0x42, module.__name__)
            row, _ = run(module, "489e")
            self.assertEqual((row.op, row.size), ("sahf", 2), module.__name__)

    def test_sahf_loads_flags_and_keeps_of(self):
        for module in MODULES:
            # AH = 1101_0101b: SF/ZF/PF/CF set (AF bit ignored, not
            # modelled); OF preset True must survive SAHF.
            row, mach = run(module, "9e", rax=0xD500, flags={"of": True})
            self.assertEqual((row.op, row.size), ("sahf", 1), module.__name__)
            self.assertTrue(mach.sf and mach.zf and mach.pf and mach.cf)
            self.assertTrue(mach.of, module.__name__)
            # AH = 0 clears all four modelled flags.
            _, mach = run(module, "9e", rax=0,
                          flags={"sf": True, "zf": True, "pf": True,
                                 "cf": True})
            self.assertFalse(mach.sf or mach.zf or mach.pf or mach.cf)

    def test_lahf_after_undefined_pf_halts(self):
        for module in MODULES:
            # PF is poisoned to None after mul/imul/div in these tools;
            # LAHF must refuse rather than invent a parity bit, and a
            # following SAHF restores a concrete PF.
            with self.assertRaises(module.Halt, msg=module.__name__):
                run(module, "9f", flags={"pf": None})
            _, mach = run(module, "9e", rax=0x0400, flags={"pf": None})
            self.assertTrue(mach.pf, module.__name__)


if __name__ == "__main__":
    unittest.main()
