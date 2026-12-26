#!/usr/bin/env python3
"""CVTSS2SD (F3 0F 5A) in two #115 ledger tools.

Both interpreters decode and execute the scalar-double siblings
CVTSI2SD (F2 0F 2A), CVTTSD2SI (F2 0F 2C) and ADDSD (F2 0F 58), but
CVTSS2SD fell through to "unlisted opcode 0f 5a" in both.  Per Intel SDM
the low dword of the source (xmm or m32) is converted from single to
double precision exactly into the destination low qword; the
destination high qword is preserved and no flags are affected.  The
F3 prefix is mandatory: the unprefixed (CVTPS2PD), 66h (CVTPD2PS) and
F2h (CVTSD2SS) forms stay undecodable here.
"""
import importlib.util, pathlib, struct, sys, types, unittest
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
MODULES = [load("ledger_maps_115"), load("ledger_push_115")]
HI = 0x1122334455667788
def run(module, code, xmm0=(0, HI), xmm1=0, xmm8=0, mem=None, rbx=0x10000000):
    data = bytes.fromhex(code) + b"\xc3" + b"\x90" * 16
    ins = module.decode_one(data, 0, 0x1000)
    ret = module.decode_one(data, ins.size, 0x1000 + ins.size)
    mach = module.Machine(None, [ins, ret])
    mach.xmm[0] = list(xmm0)
    mach.xmm[1] = [xmm1, 0]
    mach.xmm[8] = [xmm8, HI]
    mach.regs[3] = rbx
    if mem is not None:
        arena = mach.arena(0x10000, strict=False)
        mach.regs[3] = arena.base + (rbx & 0xffff)
        mach.store(mach.regs[3], 4, mem)
    mach.cf = mach.zf = True
    mach.run(0x1000)
    return ins, mach
def dbl(bits32):
    v = struct.unpack("<f", struct.pack("<I", bits32))[0]
    return struct.unpack("<Q", struct.pack("<d", v))[0]
class Cvtss2sdTest(unittest.TestCase):
    def test_siblings_still_work(self):
        for m in MODULES:
            # cvtsi2sd xmm0, eax with eax = -3 (regs[0] set via xmm1 slot unused)
            ins, mach = run(m, "f20f2ac0")
            self.assertEqual(ins.op, "cvtsi2sd")
            _, mach = run(m, "f20f58c1", xmm0=(dbl(0x3fc00000), HI),
                          xmm1=dbl(0x40000000))  # addsd 1.5 + 2.0
            self.assertEqual(mach.xmm[0], [dbl(0x40600000), HI])
    def test_convert_exact_and_preserve_high(self):
        for m in MODULES:
            for bits in (0x3fc00000, 0x00000000, 0x80000000, 0x7f800000,
                         0xff800000, 0x7fc00000, 0x7f800001, 0x00000001,
                         0x00800000, 0x7f7fffff, 0xbf800000):
                ins, mach = run(m, "f30f5ac1", xmm1=bits | (0xdeadbeef << 32))
                self.assertEqual((ins.op, ins.size), ("cvtss2sd", 4))
                self.assertEqual(mach.xmm[0], [dbl(bits), HI], hex(bits))
                self.assertTrue(mach.cf and mach.zf)
    def test_memory_and_rex_forms(self):
        for m in MODULES:
            # m32 source, deliberately unaligned: scalar loads allow it.
            _, mach = run(m, "f30f5a03", mem=0x40490fdb, rbx=0x10000001)
            self.assertEqual(mach.xmm[0], [dbl(0x40490fdb), HI])
            # REX.R: cvtss2sd xmm8, xmm1; REX.B: cvtss2sd xmm0, xmm8
            _, mach = run(m, "f3440f5ac1", xmm1=0x3fc00000)
            self.assertEqual(mach.xmm[8], [dbl(0x3fc00000), HI])
            _, mach = run(m, "f3410f5ac0", xmm8=0x40000000)
            self.assertEqual(mach.xmm[0], [dbl(0x40000000), HI])
    def test_refusals(self):
        for m in MODULES:
            for code in ("0f5ac1", "660f5ac1", "f20f5ac1", "670f5ac1"):
                with self.assertRaises(Exception, msg=code):
                    run(m, code, xmm1=0x3fc00000)
if __name__ == "__main__":
    unittest.main()
