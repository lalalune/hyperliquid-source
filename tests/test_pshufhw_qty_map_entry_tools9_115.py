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
MODULES = ['qty_map_entry_115']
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

if __name__ == "__main__":
    unittest.main()
