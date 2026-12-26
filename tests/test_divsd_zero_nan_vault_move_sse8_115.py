import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _n in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_n, types.ModuleType(_n))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].eh_frame_records = lambda *a: []
import vault_move_115 as m
def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
class T(unittest.TestCase):
    def test_zero_divisor_nan_bits(self):
        # DIVSD 0.0/0.0 yields the indefinite QNaN 0xfff8000000000000,
        # and a NaN dividend is returned quieted with payload kept,
        # as the sibling fdiv helpers in the other #115 tools do.
        self.assertEqual(dbits(m.fdiv(0.0, 0.0)), 0xFFF8000000000000)
        self.assertEqual(dbits(m.fdiv(-0.0, 0.0)), 0xFFF8000000000000)
        snan = struct.unpack("<d", struct.pack("<Q", 0x7FF0000000000001))[0]
        self.assertEqual(dbits(m.fdiv(snan, 0.0)), 0x7FF8000000000001)
        self.assertEqual(m.fdiv(1.0, -0.0), float("-inf"))
        self.assertEqual(m.fdiv(1.0, 2.0), 0.5)
if __name__ == "__main__":
    unittest.main()
