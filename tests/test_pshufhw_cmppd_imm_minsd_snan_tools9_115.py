import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
if not hasattr(sys.modules["decimal_from_f64_115"], "spec_kernel"):
    sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a, **k: None

try:
    import x86_115  # noqa: F401
except ModuleNotFoundError:
    _x = types.ModuleType("x86_115")
    _x.fdiv = lambda a, b: a / b
    _x.sse_arith = lambda *a: 0
    sys.modules["x86_115"] = _x
MODULES = ['quantities_dispatch115', 'quantities_price_map_115', 'quantity_pass_x86_115', 'vault_base_conversion115']
def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def run(m, code, xmm):
    ins = m.decode(lambda va, n: code + b"\x90" * 16, 0)
    mach = m.Machine.__new__(m.Machine)
    mach.regs = [0] * 16
    mach.xmm = list(xmm) + [0] * (16 - len(xmm))
    mach.memory = types.SimpleNamespace(read=lambda a, w: 0, write=lambda a, w, v: None)
    mach.cf = mach.zf = mach.sf = mach.of = mach.pf = mach.af = False
    mach.unsupported_flags = set()
    mach.step(ins)
    return mach
class T(unittest.TestCase):
    def test_pshufhw_f3_0f70(self):
        # F3 0F 70 /r imm8 is PSHUFHW: shuffle the high four words
        # of the source, copy its low qword. F2 0F 70 (PSHUFLW) and
        # 66 0F 70 (PSHUFD) are unchanged.
        src = sum(w << (16 * i) for i, w in enumerate([10, 11, 12, 13, 20, 21, 22, 23]))
        for name in MODULES:
            m = __import__(name)
            mach = run(m, b"\xf3\x0f\x70\xc1\x1b", [0, src])
            self.assertEqual([mach.xmm[0] >> (16 * i) & 0xFFFF for i in range(8)],
                             [10, 11, 12, 13, 23, 22, 21, 20], name)
            mach = run(m, b"\xf2\x0f\x70\xc1\x1b", [0, src])
            self.assertEqual([mach.xmm[0] >> (16 * i) & 0xFFFF for i in range(8)],
                             [13, 12, 11, 10, 20, 21, 22, 23], name)
    def test_cmppd_predicate_imm_masked(self):
        # CMPPD imm8: only bits 2:0 select the predicate.
        for name in MODULES:
            m = __import__(name)
            a = dbits(1.0) | dbits(3.0) << 64
            b = dbits(2.0) | dbits(2.0) << 64
            for imm in (0x0D, 0x85):  # predicate 5 (NLT)
                mach = run(m, bytes([0x66, 0x0F, 0xC2, 0xC1, imm]), [a, b])
                self.assertEqual(mach.xmm[0], ((1 << 64) - 1) << 64, (name, imm))
    def test_cmpsd_eq_imm_masked(self):
        # CMPSD imm8 8 is predicate 0 (EQ); vault_base_conversion115
        # does not model CMPSD at all, so it is skipped here.
        for name in MODULES:
            if name == "vault_base_conversion115":
                continue
            m = __import__(name)
            mach = run(m, b"\xf2\x0f\xc2\xc1\x08", [dbits(1.0) | 0xAB << 64, dbits(1.0)])
            self.assertEqual(mach.xmm[0], ((1 << 64) - 1) | 0xAB << 64, name)
    def test_minsd_maxsd_snan_second_operand_quieted(self):
        for name in MODULES:
            m = __import__(name)
            snan = 0x7FF0000000000001
            for code in (b"\xf2\x0f\x5d\xc1", b"\xf2\x0f\x5f\xc1"):
                mach = run(m, code, [dbits(1.0) | 0xAB << 64, snan])
                self.assertEqual(mach.xmm[0], (snan | 1 << 51) | 0xAB << 64, name)

if __name__ == "__main__":
    unittest.main()
