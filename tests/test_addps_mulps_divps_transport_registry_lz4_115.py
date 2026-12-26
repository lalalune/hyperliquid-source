#!/usr/bin/env python3
"""ADDPS/MULPS/DIVPS (0F 58/59/5E) in node #115 evaluators.

Intel SDM: packed single-precision add/mul/div over four independent
32-bit lanes (xmm/m128 source). Both tools decoded the packed-double
siblings ADDPD/MULPD/DIVPD (66 0F 58/59/5E) and scalar ADDSS etc.
(F3 0F 58) but refused 0f58c1/0f59c1/0f5ec1 as undecodable.
"""
import importlib.util, pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _m = types.ModuleType(_name); _m.sections = _m.eh_frame_records = None
    sys.modules.setdefault(_name, _m)
sys.path.insert(0, str(ROOT / "tools"))
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module
TOOLS = (load("transport_registry_map_115"), load("transport_lz4_compress_115"))
def pack(*vals):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32*i) for i, v in enumerate(vals))
def packbits(*vals):
    return sum(v << (32*i) for i, v in enumerate(vals))
class FakeImage:
    def __init__(self, code): self.blob = code
    def offset(self, va): return va - 0x1000
def run(mod, hexcode, xmm=None, heap=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    for index, value in (xmm or {}).items(): mach.xmm[index] = value
    if heap is not None:
        mach.regs[0] = mod.HEAP_BASE; mach.memory.heap[:16] = heap.to_bytes(16, "little")
    row = mod.decode(mach.read_code, 0x1000)
    return mach, mach.step(row)
class PackedSingle(unittest.TestCase):
    def test_addps_lanes(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "0f58c1", xmm={0: pack(1.5, -2.0, 0.25, 100.0), 1: pack(0.5, 2.0, 0.75, -40.0)})
            self.assertEqual(nxt, 0x1003); self.assertEqual(mach.xmm[0], pack(2.0, 0.0, 1.0, 60.0))
    def test_mulps_m128_and_divps(self):
        for mod in TOOLS:
            mach, _ = run(mod, "0f5900", xmm={0: pack(2.0, 3.0, -4.0, 0.5)}, heap=pack(10.0, 0.5, 2.0, 8.0))
            self.assertEqual(mach.xmm[0], pack(20.0, 1.5, -8.0, 4.0))
            mach, _ = run(mod, "0f5ec1", xmm={0: pack(10.0, 1.0, -9.0, 7.0), 1: pack(4.0, 8.0, 3.0, 2.0)})
            self.assertEqual(mach.xmm[0], pack(2.5, 0.125, -3.0, 3.5))
    def test_nan_and_div_zero_lanes(self):
        for mod in TOOLS:
            # lane0: sNaN dest quieted; lane1: 0/0 indefinite; lane2: 1/0 +inf; lane3: -1/0 -inf
            mach, _ = run(mod, "0f5ec1", xmm={0: packbits(0x7F800001, 0, 0x3F800000, 0xBF800000), 1: packbits(0x3F800000, 0, 0, 0)})
            self.assertEqual(mach.xmm[0], packbits(0x7FC00001, 0xFFC00000, 0x7F800000, 0xFF800000))
            # source NaN wins when dest is not NaN, quieted
            mach, _ = run(mod, "0f58c1", xmm={0: pack(1.0, 1.0, 1.0, 1.0), 1: packbits(0xFFA00000, 0x3F800000, 0x3F800000, 0x3F800000)})
            self.assertEqual(mach.xmm[0] & 0xFFFFFFFF, 0xFFE00000)
    def test_extended_dest_and_siblings(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "440f58c1", xmm={8: pack(1.0, 2.0, 3.0, 4.0), 1: pack(10.0, 20.0, 30.0, 40.0)})
            self.assertEqual(nxt, 0x1004); self.assertEqual(mach.xmm[8], pack(11.0, 22.0, 33.0, 44.0))
            # packed-double and scalar siblings still decode/execute
            mach, _ = run(mod, "660f58c1", xmm={0: pack(1.0, 0, 2.0, 0), 1: pack(3.0, 0, 4.0, 0)})
            self.assertIsNotNone(mach.xmm[0])
            mach, _ = run(mod, "f30f58c1", xmm={0: pack(1.5, 9.0, 9.0, 9.0), 1: pack(0.5, 0, 0, 0)})
            self.assertEqual(mach.xmm[0], pack(2.0, 9.0, 9.0, 9.0))
if __name__ == "__main__":
    unittest.main()
