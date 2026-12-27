import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents", "decimal_from_f64_115"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
sys.modules["decimal_from_f64_115"].spec_kernel = lambda *a: None
import re21_storage_opcodes_b115 as m
class FakeImage:
    relative = {}
    def __init__(self, code): self._code = code
    def code(self, va, size): return (self._code + bytes(16))[:size]
    def section_of(self, va): return (None, None)
    def read(self, va, size): return bytes(size)
def run(raw, xmm):
    mach = m.Machine(FakeImage(raw))
    for i, v in xmm.items(): mach.xmm[i] = v
    mach.step(0x400000)
    return mach
def words(v): return sum(w << (16 * i) for i, w in enumerate(v))
class T(unittest.TestCase):
    def test_prefix_precedence(self):
        src = words([10, 11, 12, 13, 20, 21, 22, 23])
        # F3 0F 70 is PSHUFHW; a redundant 66 in either order does
        # not make it PSHUFD, and F3 after F2 wins over PSHUFLW.
        for raw in ("f30f70c11b", "66f30f70c11b", "f3660f70c11b", "f2f30f70c11b"):
            self.assertEqual(run(bytes.fromhex(raw), {1: src}).xmm[0],
                             words([10, 11, 12, 13, 23, 22, 21, 20]), raw)
        # F2 F3 0F 11 is a MOVSS store (4 bytes), not MOVSD.
        mach = run(bytes.fromhex("f2f30f11c1"),
                   {0: 0x11223344, 1: (1 << 128) - 1})
        self.assertEqual(mach.xmm[1], ((1 << 128) - 1) & ~0xffffffff | 0x11223344)
        # F3 F2 0F 10 is a MOVSD load (8 bytes), not MOVSS.
        mach = run(bytes.fromhex("f3f20f10c1"),
                   {0: (1 << 128) - 1, 1: 0x1122334455667788})
        self.assertEqual(mach.xmm[0], ((1 << 128) - 1) & ~((1 << 64) - 1) | 0x1122334455667788)
if __name__ == "__main__":
    unittest.main()
