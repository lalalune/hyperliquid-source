#!/usr/bin/env python3
"""CVTSD2SS (F2 0F 5A) in two #115 ledger tools.

Both interpreters decode and execute the scalar-double siblings
ADDSD/MULSD/SUBSD/MINSD/DIVSD/MAXSD (F2 0F 58/59/5C/5D/5E/5F) and
CVTSI2SD (F2 0F 2A), but CVTSD2SS fell through to "unlisted opcode
0f 5a" in both.  Per Intel SDM the destination low dword is the
source low double converted to single precision and bits 127:32 of
the destination are preserved; overflow gives infinity, a NaN is
quieted, and -0 stays -0.  The F3 (CVTSS2SD), 66 (CVTPD2PS) and
no-prefix (CVTPS2PD) forms of 0F 5A stay unmodelled.
"""
import importlib.util, math, pathlib, struct, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module
MODULES = [load("ledger_maps_115"), load("ledger_push_115")]
DST = [0x1122334455667788, 0x99aabbccddeeff00]
def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def run(module, code, src_bits=None):
    code = bytes.fromhex(code)
    ins = module.decode_one(code + b"\xc3", 0, 0x1000)
    ret = module.decode_one(b"\xc3", 0, 0x1000 + ins.size)
    machine = module.Machine(None, [ins, ret])
    arena = machine.arena(0x1000, strict=False)
    machine.regs[3] = arena.base
    if src_bits is not None:
        machine.store(arena.base, 8, src_bits)
        machine.xmm[1] = [src_bits, 0]
    machine.xmm[0] = list(DST)
    machine.xmm[8] = list(DST)
    machine.run(0x1000)
    return machine
def low(machine, reg=0): return machine.xmm[reg][0] & 0xffffffff
class Cvtsd2ssTest(unittest.TestCase):
    def test_sibling_addsd_still_works(self):
        for m in MODULES:
            machine = run(m, "f20f58c1", dbits(1.5))
            self.assertEqual(machine.xmm[0][0], dbits(struct.unpack("<d", struct.pack("<Q", DST[0]))[0] + 1.5))
    def test_convert_low_dword_upper_preserved(self):
        for m in MODULES:
            machine = run(m, "f20f5ac1", dbits(1.5))
            self.assertEqual(low(machine), 0x3fc00000)
            self.assertEqual(machine.xmm[0], [0x112233443fc00000, DST[1]])
            machine = run(m, "f20f5ac1", dbits(0.1))
            self.assertEqual(low(machine), struct.unpack("<I", struct.pack("<f", 0.1))[0])
    def test_memory_and_rex_r(self):
        for m in MODULES:
            self.assertEqual(low(run(m, "f20f5a03", dbits(-2.5))), 0xc0200000)
            machine = run(m, "f2440f5ac1", dbits(1.5))  # cvtsd2ss xmm8, xmm1
            self.assertEqual(machine.xmm[8], [0x112233443fc00000, DST[1]])
            self.assertEqual(machine.xmm[0], DST)
    def test_signed_zero_inf_overflow_underflow(self):
        cases = [(-0.0, 0x80000000), (math.inf, 0x7f800000), (-math.inf, 0xff800000),
                 (1e300, 0x7f800000), (-1e300, 0xff800000), (1e-50, 0x00000000)]
        for m in MODULES:
            for value, expected in cases:
                self.assertEqual(low(run(m, "f20f5ac1", dbits(value))), expected, value)
    def test_nan_quieted_payload_kept(self):
        for m in MODULES:
            self.assertEqual(low(run(m, "f20f5ac1", 0x7ff8000000000000)), 0x7fc00000)
            self.assertEqual(low(run(m, "f20f5ac1", 0x7ff4000000000001)), 0x7fe00000)
            self.assertEqual(low(run(m, "f20f5ac1", 0xfff8000000000000)), 0xffc00000)
    def test_neighbour_forms_stay_unmodelled(self):
        for m in MODULES:
            for code in ("f30f5ac1", "660f5ac1", "0f5ac1"):
                with self.assertRaises(m.EvidenceError):
                    run(m, code, dbits(1.5))
if __name__ == "__main__":
    unittest.main()
