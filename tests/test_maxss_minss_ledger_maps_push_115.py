#!/usr/bin/env python3
"""MAXSS/MINSS (F3 0F 5F/5D) in two #115 ledger tools.

Both interpreters decode and execute the scalar-double siblings
MINSD/MAXSD (F2 0F 5D/5F), but the scalar-single forms fell through
to "unlisted opcode 0f 5d/5f" in both.  Per Intel SDM only the low
dword of the destination is written and bits 127:32 are preserved;
the destination wins only on a strict comparison, otherwise the
source bits are copied verbatim (equal incl. signed zeros, or
unordered, so a NaN source stays unquieted).  The 66 (MAXPD/MINPD)
and no-prefix (MAXPS/MINPS) forms of 0F 5D/5F stay unmodelled.
"""
import importlib.util, pathlib, struct, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module
MODULES = [load("ledger_maps_115"), load("ledger_push_115")]
UPPER = [0x1122334400000000, 0x99aabbccddeeff00]
def fbits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def run(module, code, dst_bits, src_bits):
    code = bytes.fromhex(code)
    ins = module.decode_one(code + b"\xc3", 0, 0x1000)
    ret = module.decode_one(b"\xc3", 0, 0x1000 + ins.size)
    machine = module.Machine(None, [ins, ret])
    arena = machine.arena(0x1000, strict=False)
    machine.regs[3] = arena.base
    machine.store(arena.base, 4, src_bits)
    machine.xmm[1] = [src_bits, 0]
    machine.xmm[0] = [UPPER[0] | dst_bits, UPPER[1]]
    machine.xmm[8] = [UPPER[0] | dst_bits, UPPER[1]]
    machine.run(0x1000)
    return machine
def low(machine, reg=0): return machine.xmm[reg][0] & 0xffffffff
class MaxssMinssTest(unittest.TestCase):
    def test_sibling_maxsd_still_works(self):
        for m in MODULES:
            code = bytes.fromhex("f20f5fc1")
            ins = m.decode_one(code + b"\xc3", 0, 0x1000)
            ret = m.decode_one(b"\xc3", 0, 0x1000 + ins.size)
            machine = m.Machine(None, [ins, ret])
            machine.xmm[0] = [dbits(1.5), UPPER[1]]
            machine.xmm[1] = [dbits(2.5), 0]
            machine.run(0x1000)
            self.assertEqual(machine.xmm[0], [dbits(2.5), UPPER[1]])
    def test_max_min_low_dword_upper_preserved(self):
        for m in MODULES:
            for code, expected in (("f30f5fc1", fbits(2.5)), ("f30f5dc1", fbits(1.5))):
                machine = run(m, code, fbits(1.5), fbits(2.5))
                self.assertEqual(low(machine), expected)
                self.assertEqual(machine.xmm[0], [UPPER[0] | expected, UPPER[1]])
                machine = run(m, code, fbits(2.5), fbits(1.5))
                self.assertEqual(low(machine), fbits(2.5) if code[4:6] == "5f" else fbits(1.5))
            machine = run(m, "f30f5fc1", fbits(-1.5), fbits(-2.5))
            self.assertEqual(low(machine), fbits(-1.5))
            machine = run(m, "f30f5dc1", fbits(-1.5), fbits(-2.5))
            self.assertEqual(low(machine), fbits(-2.5))
    def test_memory_and_rex_r(self):
        for m in MODULES:
            self.assertEqual(low(run(m, "f30f5f03", fbits(1.5), fbits(2.5))), fbits(2.5))
            self.assertEqual(low(run(m, "f30f5d03", fbits(2.5), fbits(1.5))), fbits(1.5))
            machine = run(m, "f3440f5dc1", fbits(2.5), fbits(1.5))  # minss xmm8, xmm1
            self.assertEqual(machine.xmm[8], [UPPER[0] | fbits(1.5), UPPER[1]])
            self.assertEqual(machine.xmm[0], [UPPER[0] | fbits(2.5), UPPER[1]])
    def test_signed_zero_and_inf_take_source(self):
        for m in MODULES:
            for code in ("f30f5fc1", "f30f5dc1"):
                self.assertEqual(low(run(m, code, 0x00000000, 0x80000000)), 0x80000000)
                self.assertEqual(low(run(m, code, 0x80000000, 0x00000000)), 0x00000000)
            self.assertEqual(low(run(m, "f30f5fc1", 0xff800000, 0x7f800000)), 0x7f800000)
            self.assertEqual(low(run(m, "f30f5dc1", 0xff800000, 0x7f800000)), 0xff800000)
    def test_nan_source_verbatim_dest_nan_replaced(self):
        for m in MODULES:
            for code in ("f30f5fc1", "f30f5dc1"):
                self.assertEqual(low(run(m, code, 0x7fc00001, fbits(1.5))), fbits(1.5))
                self.assertEqual(low(run(m, code, fbits(1.5), 0x7fc00001)), 0x7fc00001)
                self.assertEqual(low(run(m, code, 0x7f800001, fbits(1.5))), fbits(1.5))
                self.assertEqual(low(run(m, code, fbits(1.5), 0x7f800001)), 0x7f800001)
    def test_neighbour_forms_stay_unmodelled(self):
        for m in MODULES:
            for code in ("660f5fc1", "660f5dc1", "0f5fc1", "0f5dc1"):
                with self.assertRaises(m.EvidenceError):
                    run(m, code, fbits(1.5), fbits(2.5))
if __name__ == "__main__":
    unittest.main()
