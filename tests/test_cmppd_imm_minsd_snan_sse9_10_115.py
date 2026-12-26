import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a: None
MODULES = ['re008_listener_chan_115', 're19_json_number_tail_115', 're8_quorum_count115', 'ripemd160_precompile_115', 'risk_position_family115']
def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def run(m, code, xmm):
    ins = m.decode(lambda va, n: code + b"\x90" * 16, 0)
    mach = m.Machine.__new__(m.Machine)
    mach.regs = [0] * 16
    mach.xmm = list(xmm) + [0] * (16 - len(xmm))
    mach.memory = types.SimpleNamespace(read=lambda a, w: 0, write=lambda a, w, v: None)
    mach.intercepts = {}
    mach.cf = mach.zf = mach.sf = mach.of = mach.pf = mach.af = False
    mach.unsupported_flags = set()
    mach.step(ins)
    return mach
class T(unittest.TestCase):
    def test_cmppd_predicate_imm_masked(self):
        # CMPPD imm8: only bits 2:0 select the predicate, bits 7:3
        # are ignored (like pinsrw/pextrw imm8 & 7 in these files).
        for name in MODULES:
            m = __import__(name)
            a = dbits(1.0) | dbits(3.0) << 64
            b = dbits(2.0) | dbits(2.0) << 64
            # 66 0F C2 C1 0D: cmppd xmm0, xmm1, imm 13 -> predicate 5 (NLT)
            mach = run(m, b"\x66\x0f\xc2\xc1\x0d", [a, b])
            self.assertEqual(mach.xmm[0], ((1 << 64) - 1) << 64, name)
            # imm 0x85 -> predicate 5 as well (bits 7:3 ignored)
            mach = run(m, b"\x66\x0f\xc2\xc1\x85", [a, b])
            self.assertEqual(mach.xmm[0], ((1 << 64) - 1) << 64, name)
    def test_minsd_maxsd_snan_second_operand_quieted(self):
        # MINSD/MAXSD: an SNaN second operand is returned as a QNaN.
        for name in MODULES:
            m = __import__(name)
            snan = 0x7FF0000000000001
            for code in (b"\xf2\x0f\x5d\xc1", b"\xf2\x0f\x5f\xc1"):
                mach = run(m, code, [dbits(1.0) | 0xAB << 64, snan])
                self.assertEqual(mach.xmm[0], (0xAB << 64) | snan | (1 << 51), (name, code.hex()))
            mach = run(m, b"\xf2\x0f\x5d\xc1", [dbits(1.0), dbits(2.0)])
            self.assertEqual(mach.xmm[0] & ((1 << 64) - 1), dbits(1.0), name)
            mach = run(m, b"\xf2\x0f\x5f\xc1", [dbits(1.0), dbits(2.0)])
            self.assertEqual(mach.xmm[0] & ((1 << 64) - 1), dbits(2.0), name)
if __name__ == "__main__":
    unittest.main()
