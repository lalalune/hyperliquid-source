import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "token_decimal_scaling_115", "decimal_from_f64_115", "x86_115"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
sys.modules["x86_115"].fdiv = lambda a, b: a / b
sys.modules["x86_115"].sse_arith = lambda *a: 0
sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a: None
import mid_market_order_builder_115 as m
def run(code, xmm0=0, xmm1=0):
    ins = m.decode(lambda va, n: code + b"\x90" * 16, 0)
    mach = m.Machine.__new__(m.Machine)
    mach.regs = [0xAAAAAAAAAAAAAAAA] * 16
    mach.xmm = [xmm0, xmm1] + [0] * 14
    mach.memory = types.SimpleNamespace(read=lambda a, w: 0, write=lambda a, w, v: None,
                                        bytes_at=lambda a, n: bytes(n))
    mach.step(ins)
    return mach
def d2(*v): return sum(struct.unpack("<Q", struct.pack("<d", x))[0] << (64 * i) for i, x in enumerate(v))
def f4(*v): return sum(struct.unpack("<I", struct.pack("<f", x))[0] << (32 * i) for i, x in enumerate(v))
def words(v): return sum(w << (16 * i) for i, w in enumerate(v))
class T(unittest.TestCase):
    def test_prefix_precedence(self):
        # 66 F2 / F2 66 0F 5C is SUBSD, not SUBPD.
        for raw in ("66f20f5cc1", "f2660f5cc1"):
            mach = run(bytes.fromhex(raw), d2(10.0, 2.0), d2(1.0, 20.0))
            self.assertEqual(mach.xmm[0], d2(9.0, 2.0), raw)
        # 66 F3 0F 5C is SUBSS, not SUBPD.
        mach = run(bytes.fromhex("66f30f5cc1"), f4(10.0, 2.0, 3.0, 4.0), f4(1.0, 20.0, 30.0, 40.0))
        self.assertEqual(mach.xmm[0], f4(9.0, 2.0, 3.0, 4.0))
        # F3 0F 70 is PSHUFHW even with a redundant 66; F2 F3 too.
        src = words([10, 11, 12, 13, 20, 21, 22, 23])
        for raw in ("66f30f70c11b", "f3660f70c11b", "f2f30f70c11b"):
            self.assertEqual(run(bytes.fromhex(raw), 0, src).xmm[0],
                             words([10, 11, 12, 13, 23, 22, 21, 20]), raw)
        # 66 F3 0F 7E is MOVQ xmm, xmm, not a MOVD store.
        mach = run(bytes.fromhex("66f30f7ec1"), 0, (0xDEAD << 64) | 0x1122334455667788)
        self.assertEqual(mach.xmm[0], 0x1122334455667788)
        # Last F2/F3 wins: F2 F3 0F 58 ADDSS, F3 F2 0F 58 ADDSD.
        mach = run(bytes.fromhex("f2f30f58c1"), f4(1.0, 2.0, 3.0, 4.0), f4(10.0, 20.0, 30.0, 40.0))
        self.assertEqual(mach.xmm[0], f4(11.0, 2.0, 3.0, 4.0))
        mach = run(bytes.fromhex("f3f20f58c1"), d2(1.0, 2.0), d2(10.0, 20.0))
        self.assertEqual(mach.xmm[0], d2(11.0, 2.0))
if __name__ == "__main__":
    unittest.main()
