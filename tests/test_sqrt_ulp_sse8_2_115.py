import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
MODULES = ['prune_user_states_115', 'transport_lz4_compress_115', 'transport_peer_json_115', 'transport_registry_map_115']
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
    def test_sqrtsd_correctly_rounded(self):
        # SQRTSD/SQRTPD are IEEE correctly rounded. Computing the
        # lane with value ** 0.5 (pow) lands 1 ulp off for some
        # doubles; math.sqrt is the correctly rounded result the
        # sibling interpreters already use.
        src = 0x2B57C724FDCD9D48   # 6.794462314275154e-100
        want = 0x35A3814A35D18384  # correctly rounded sqrt
        for name in MODULES:
            m = __import__(name)
            # F2 0F 51 C1: sqrtsd xmm0, xmm1 (upper qword preserved)
            mach = run(m, b"\xf2\x0f\x51\xc1", [0xAB << 64, src])
            self.assertEqual(mach.xmm[0], (0xAB << 64) | want, name)
            # 66 0F 51 C1: sqrtpd xmm0, xmm1, both lanes
            mach = run(m, b"\x66\x0f\x51\xc1", [0, src | src << 64])
            self.assertEqual(mach.xmm[0], want | want << 64, name)
            # ordinary exact case unchanged: sqrt(4.0) == 2.0
            four = struct.unpack("<Q", struct.pack("<d", 4.0))[0]
            two = struct.unpack("<Q", struct.pack("<d", 2.0))[0]
            mach = run(m, b"\xf2\x0f\x51\xc1", [0, four])
            self.assertEqual(mach.xmm[0] & ((1 << 64) - 1), two, name)
if __name__ == "__main__":
    unittest.main()
