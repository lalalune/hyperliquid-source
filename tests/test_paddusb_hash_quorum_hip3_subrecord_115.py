#!/usr/bin/env python3
"""PADDUSB (66 0F DC) in two #115 hash-quorum/hip3-subrecord tools.

Both interpreters decode and execute the saturating-subtraction sibling
PSUBUSB (66 0F D8), but PADDUSB fell through to "undecodable opcode
0xf" in both.  Per Intel SDM each unsigned byte lane of the destination
is replaced by min(dst + src, 255); the 66h prefix is mandatory, a
memory source must be 16-byte aligned (mirroring PSUBUSB here), and no
flags are affected.  The unprefixed MMX form and F2/F3 forms stay
undecodable.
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
MODULES = [load("hash_quorum_state_wire_115"), load("hip3_subrecord_helpers_115")]
class FakeImage:
    def __init__(self, data):
        self.data = data
        self.cache = {}
        self.reloc = {}
    def read(self, va, n):
        return self.data[va - 0x1000:va - 0x1000 + n]
def run(module, code, xmm0=0, xmm1=0, xmm8=0, mem=None, rbx=0x10000000):
    data = bytes.fromhex(code) + b"\xc3" + b"\x90" * 16
    image = FakeImage(data)
    ins = module.decode(image, 0x1000)
    mach = module.Machine(image, {})
    mach.xmm[0] = xmm0
    mach.xmm[1] = xmm1
    mach.xmm[8] = xmm8
    mach.regs[3] = rbx
    if mem is not None:
        mach.store(0x10000000, mem, 16)
    mach.cf = mach.zf = True
    mach.run(0x1000)
    return ins, mach
DST = int.from_bytes(bytes([0, 1, 100, 200, 255, 254, 128, 127,
                            10, 20, 30, 40, 50, 60, 70, 80]), "little")
SRC = int.from_bytes(bytes([0, 1, 100, 100, 1, 1, 128, 128,
                            246, 236, 226, 216, 206, 196, 186, 176]), "little")
def lanes(a, b, fn):
    return int.from_bytes(bytes(fn(x, y) for x, y in
                                zip(a.to_bytes(16, "little"),
                                    b.to_bytes(16, "little"))), "little")
class PaddusbTest(unittest.TestCase):
    def test_sibling_psubusb_still_works(self):
        for m in MODULES:
            _, mach = run(m, "660fd8c1", xmm0=DST, xmm1=SRC)
            self.assertEqual(mach.xmm[0], lanes(DST, SRC, lambda a, b: max(a - b, 0)))
    def test_saturating_add(self):
        for m in MODULES:
            ins, mach = run(m, "660fdcc1", xmm0=DST, xmm1=SRC)
            self.assertEqual((ins.op, ins.length), ("paddusb", 4))
            self.assertEqual(mach.xmm[0], lanes(DST, SRC, lambda a, b: min(a + b, 255)))
            # Exact 255 stays 255; 255 + 0 and 0 + 0 are identities.
            _, mach = run(m, "660fdcc1", xmm0=(1 << 128) - 1, xmm1=0)
            self.assertEqual(mach.xmm[0], (1 << 128) - 1)
            _, mach = run(m, "660fdcc1", xmm0=0, xmm1=0)
            self.assertEqual(mach.xmm[0], 0)
            self.assertTrue(mach.cf and mach.zf)
    def test_memory_and_rex_forms(self):
        for m in MODULES:
            _, mach = run(m, "660fdc03", xmm0=DST, mem=SRC)
            self.assertEqual(mach.xmm[0], lanes(DST, SRC, lambda a, b: min(a + b, 255)))
            # REX.R: paddusb xmm8, xmm1; REX.B: paddusb xmm0, xmm8
            _, mach = run(m, "66440fdcc1", xmm1=SRC, xmm8=DST)
            self.assertEqual(mach.xmm[8], lanes(DST, SRC, lambda a, b: min(a + b, 255)))
            _, mach = run(m, "66410fdcc0", xmm0=DST, xmm8=SRC)
            self.assertEqual(mach.xmm[0], lanes(DST, SRC, lambda a, b: min(a + b, 255)))
    def test_refusals(self):
        for m in MODULES:
            for code in ("0fdcc1", "f20fdcc1", "f30fdcc1", "670fdcc1"):
                with self.assertRaises(Exception, msg=code):
                    run(m, code, xmm0=DST, xmm1=SRC)
            with self.assertRaises(Exception):  # misaligned memory source
                run(m, "660fdc03", xmm0=DST, mem=SRC, rbx=0x10000001)
if __name__ == "__main__":
    unittest.main()
