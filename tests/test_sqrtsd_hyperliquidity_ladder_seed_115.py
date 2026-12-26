#!/usr/bin/env python3
"""SQRTSD (F2 0F 51) in two #115 hyperliquidity tools.

Both interpreters decode and execute the scalar-double siblings
ADDSD/MULSD/SUBSD/MINSD/MAXSD (F2 0F 58/59/5C/5D/5F), but SQRTSD
fell through to "instruction (15, 81) ... is not modelled" in both.
Per Intel SDM the low lane is the square root of the source low
lane and the destination upper qword is preserved; a negative
non-zero source gives the indefinite QNaN and -0 stays -0.  The
packed/single forms (66/F3/no-prefix 0F 51) stay unmodelled.
"""
import importlib.util, math, pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu  # noqa: E402
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module
MODULES = [load("hyperliquidity_ladder_115"), load("hyperliquidity_seed_115")]
class Image:
    def __init__(self, code):
        self.data = code + b"\xc3" + b"\x90" * 64
        self.text_va, self.text_off, self.text_size, self.cache = 0x1000, 0, len(self.data), {}
    def fetch(self, va):
        if va not in self.cache: self.cache[va] = cpu.decode(self.data, va - 0x1000, va)
        return self.cache[va]
    def read_only(self, va): return None
def run(module, code, a=(2.0, 9.0), b=(16.0, 8.0)):
    machine = module.Machine(Image(code))
    machine.xmm[0] = struct.pack("<dd", *a)
    machine.xmm[1] = None if b is None else struct.pack("<dd", *b)
    machine.xmm[8] = struct.pack("<dd", *a)
    machine.set_reg(3, 0x2000)
    if b is not None:
        for i, value in enumerate(b):
            machine.store(0x2000 + 8 * i, 8, struct.unpack("<Q", struct.pack("<d", value))[0])
    machine.set_reg(4, 0x3000); machine.store(0x3000, 8, cpu.RETURN_MARK)
    try: machine.run(0x1000)
    except cpu.Done: pass
    return machine
def lanes(machine, reg=0): return struct.unpack("<dd", machine.xmm[reg])
SQRTSD = bytes.fromhex("f20f51c1")  # sqrtsd xmm0, xmm1
MULSD = bytes.fromhex("f20f59c1")   # mulsd xmm0, xmm1
class SqrtsdTest(unittest.TestCase):
    def test_sibling_mulsd_still_works(self):
        for m in MODULES: self.assertEqual(lanes(run(m, MULSD, b=(5.0, 8.0))), (10.0, 9.0))
    def test_low_lane_sqrt_upper_preserved(self):
        for m in MODULES:
            self.assertEqual(lanes(run(m, SQRTSD)), (4.0, 9.0))
            self.assertEqual(lanes(run(m, SQRTSD, b=(2.0, 8.0))), (math.sqrt(2.0), 9.0))
            self.assertEqual(lanes(run(m, SQRTSD, b=(math.inf, 8.0))), (math.inf, 9.0))
    def test_negative_nan_and_signed_zero(self):
        for m in MODULES:
            r = run(m, SQRTSD, b=(-1.0, 8.0)).xmm[0]
            self.assertEqual(struct.unpack("<QQ", r)[0], 0xFFF8000000000000)
            self.assertEqual(lanes(run(m, SQRTSD, b=(-1.0, 8.0)))[1], 9.0)
            r = run(m, SQRTSD, b=(-0.0, 8.0)).xmm[0]
            self.assertEqual(struct.unpack("<QQ", r)[0], 0x8000000000000000)
            self.assertTrue(math.isnan(lanes(run(m, SQRTSD, b=(math.nan, 8.0)))[0]))
    def test_memory_rex_and_unknown_forms(self):
        for m in MODULES:
            self.assertEqual(lanes(run(m, bytes.fromhex("f20f5103"))), (4.0, 9.0))  # [rbx]
            self.assertEqual(lanes(run(m, bytes.fromhex("f2440f51c1")), 8), (4.0, 9.0))  # xmm8
            self.assertIsNone(run(m, SQRTSD, b=None).xmm[0])
    def test_neighbour_forms_stay_unmodelled(self):
        for m in MODULES:
            for code in ("660f51c1", "f30f51c1", "0f51c1", "f0f20f51c1"):  # sqrtpd/ss/ps, lock
                with self.assertRaises(cpu.ToolError): run(m, bytes.fromhex(code))
if __name__ == "__main__": unittest.main()
