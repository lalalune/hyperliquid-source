import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a: None
MODULES = ['vault_amount_helper115', 'vaults_transfer_wrappers_115']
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
def words(values):
    return sum(w << (16 * i) for i, w in enumerate(values))
def dbits(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]
class T(unittest.TestCase):
    def test_pshufhw_pshuflw_pshufd(self):
        # F2 0F 70 is PSHUFLW (shuffle the low four words, copy the
        # high qword) and F3 0F 70 is PSHUFHW (the mirror image);
        # these copies rejected F3 0F 70 outright (Intel SDM Vol. 2).
        src = words([10, 11, 12, 13, 20, 21, 22, 23])
        cases = [
            (bytes.fromhex("f20f70c11b"), words([13, 12, 11, 10, 20, 21, 22, 23])),
            (bytes.fromhex("f30f70c11b"), words([10, 11, 12, 13, 23, 22, 21, 20])),
            (bytes.fromhex("660f70c11b"),
             sum(w << (32 * i) for i, w in enumerate(
                 [23 << 16 | 22, 21 << 16 | 20, 13 << 16 | 12, 11 << 16 | 10]))),
        ]
        for name in MODULES:
            m = __import__(name)
            for raw, expected in cases:
                with self.subTest(mod=name, raw=raw.hex()):
                    self.assertEqual(run(m, raw, [0, src]).xmm[0], expected)
    def test_punpcklqdq_punpckhqdq(self):
        # 66 0F 6C is PUNPCKLQDQ (interleave the low qwords) and
        # 66 0F 6D is PUNPCKHQDQ (interleave the high qwords).
        a = (0xAAAA << 64) | 0x1111
        b = (0xBBBB << 64) | 0x2222
        cases = [
            (bytes.fromhex("660f6cc1"), (0x2222 << 64) | 0x1111),
            (bytes.fromhex("660f6dc1"), (0xBBBB << 64) | 0xAAAA),
        ]
        for name in MODULES:
            m = __import__(name)
            for raw, expected in cases:
                with self.subTest(mod=name, raw=raw.hex()):
                    self.assertEqual(run(m, raw, [a, b]).xmm[0], expected)
    def test_cmppd_imm_masked_to_predicate(self):
        # Only imm8[2:0] selects the CMPPD predicate (Intel SDM);
        # 0x0D and 0x85 are both predicate 5 (NLT), not a halt.
        a = dbits(1.0) | dbits(2.0) << 64
        b = dbits(2.0) | dbits(1.0) << 64
        for name in MODULES:
            m = __import__(name)
            for imm in (0x05, 0x0D, 0x85):
                with self.subTest(mod=name, imm=imm):
                    got = run(m, bytes.fromhex("660fc2c1") + bytes([imm]), [a, b]).xmm[0]
                    self.assertEqual(got, 0xFFFFFFFFFFFFFFFF << 64)
    def test_min_max_quiet_snan_second_operand(self):
        # MINSD/MAXSD (and MINSS/MAXPD where modelled) return an
        # SNaN second operand as a QNaN (Intel SDM).
        snan = 0x7FF0000000000001
        qnan = 0x7FF8000000000001
        for name in MODULES:
            m = __import__(name)
            for raw in ("f20f5dc1", "f20f5fc1"):  # minsd / maxsd xmm0, xmm1
                with self.subTest(mod=name, raw=raw):
                    got = run(m, bytes.fromhex(raw), [dbits(1.0), snan]).xmm[0]
                    self.assertEqual(got & ((1 << 64) - 1), qnan)
            with self.subTest(mod=name, raw="minss"):
                got = run(m, bytes.fromhex("f30f5dc1"),
                          [struct.unpack("<I", struct.pack("<f", 1.0))[0], 0x7F800001]).xmm[0]
                self.assertEqual(got & 0xFFFFFFFF, 0x7FC00001)
    def test_vault_move_pshufhw_minsd(self):
        import vault_move_115 as m
        def runn(code, xmm):
            mach = m.Machine(types.SimpleNamespace(code=lambda va, n: code + b"\x90" * 16))
            mach.xmm = list(xmm) + [0] * (16 - len(xmm))
            mach.step(0)
            return mach
        src = words([10, 11, 12, 13, 20, 21, 22, 23])
        cases = [
            (bytes.fromhex("f20f70c11b"), words([13, 12, 11, 10, 20, 21, 22, 23])),
            (bytes.fromhex("f30f70c11b"), words([10, 11, 12, 13, 23, 22, 21, 20])),
            (bytes.fromhex("660f70c11b"),
             sum(w << (32 * i) for i, w in enumerate(
                 [23 << 16 | 22, 21 << 16 | 20, 13 << 16 | 12, 11 << 16 | 10]))),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw.hex()):
                self.assertEqual(runn(raw, [0, src]).xmm[0], expected)
        for raw in ("f20f5dc1", "f20f5fc1"):
            with self.subTest(raw=raw):
                got = runn(bytes.fromhex(raw), [dbits(1.0), 0x7FF0000000000001]).xmm[0]
                self.assertEqual(got & ((1 << 64) - 1), 0x7FF8000000000001)
if __name__ == "__main__":
    unittest.main()
