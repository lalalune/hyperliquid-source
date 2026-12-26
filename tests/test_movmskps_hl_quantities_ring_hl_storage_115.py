#!/usr/bin/env python3
"""MOVMSKPS (0F 50) in two #115 hl-quantities/hl-storage tools.

Both interpreters decode and execute the double-precision sibling
MOVMSKPD (66 0F 50), but the unprefixed MOVMSKPS fell through to
"undecodable opcode 0xf" in both.  Per Intel SDM the destination
receives the sign bits of the four single-precision source lanes
(lane 0 in bit 0), zero-extended; the source is register-only and
no flags are affected.  F2/F3-prefixed forms stay undecodable.
"""
import importlib.util, pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents"):
    if _n not in sys.modules:
        try:
            __import__(_n)
        except ImportError:
            _m = types.ModuleType(_n)
            _m.sections = lambda b: []
            _m.eh_frame_records = lambda b, s: (None, [])
            sys.modules[_n] = _m
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module
MODULES = [load("hl_quantities_ring_map_115"), load("hl_storage_owned_home_path_115")]
def run(module, code, xmm1=0, dest=0):
    data = bytes.fromhex(code) + b"\x90" * 8
    ins = module.decode(lambda va, n: data[va - 0x1000:va - 0x1000 + n], 0x1000)
    mach = module.Machine(None)
    mach.regs[dest] = 0xDEADBEEFCAFEBABE
    mach.xmm[1] = xmm1
    mach.xmm[8] = xmm1
    mach.cf = mach.zf = True
    mach.step(ins)
    return ins, mach
SIGNS = (1 << 127) | (1 << 95) | (1 << 31)  # lanes 3, 2, 0 negative
class MovmskpsTest(unittest.TestCase):
    def test_sibling_movmskpd_still_works(self):
        for m in MODULES:
            _, mach = run(m, "660f50c1", xmm1=SIGNS)
            self.assertEqual(mach.regs[0], 0b10)
    def test_lane_sign_bits(self):
        for m in MODULES:
            ins, mach = run(m, "0f50c1", xmm1=SIGNS)
            self.assertEqual((ins.op, ins.size), ("movmskps", 3))
            self.assertEqual(mach.regs[0], 0b1101)
            self.assertEqual(run(m, "0f50c1", xmm1=0)[1].regs[0], 0)
            self.assertEqual(run(m, "0f50c1", xmm1=(1 << 128) - 1)[1].regs[0], 0b1111)
            # Non-sign bits never leak into the mask.
            self.assertEqual(run(m, "0f50c1", xmm1=((1 << 128) - 1) ^ ((1 << 31) | (1 << 63) | (1 << 95) | (1 << 127)))[1].regs[0], 0)
    def test_rex_forms_and_flags(self):
        for m in MODULES:
            # REX.W + REX.B: movmskps rax, xmm8; REX.R: movmskps r8d, xmm1
            _, mach = run(m, "490f50c0", xmm1=SIGNS)
            self.assertEqual(mach.regs[0], 0b1101)
            _, mach = run(m, "440f50c1", xmm1=SIGNS, dest=8)
            self.assertEqual(mach.regs[8], 0b1101)
            self.assertTrue(mach.cf and mach.zf)
    def test_refusals(self):
        for m in MODULES:
            for code in ("0f5003", "f20f50c1", "f30f50c1", "670f50c1"):
                with self.assertRaises(Exception, msg=code):
                    run(m, code, xmm1=SIGNS)
if __name__ == "__main__":
    unittest.main()
