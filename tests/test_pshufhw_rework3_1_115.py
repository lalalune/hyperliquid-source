import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a: None
MODULES = ['book_insert_ring_115', 'hl_quantities_deploy_dispatch_115', 'hl_quantities_ring_map_115', 'hl_storage_owned_home_path_115', 'mid_market_order_builder_115']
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
if __name__ == "__main__":
    unittest.main()
