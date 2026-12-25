import importlib, pathlib, struct, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
def dec(m, hexcode):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
def f32(x): return struct.unpack("<I", struct.pack("<f", x))[0]
class ScalarSingleTest(unittest.TestCase):
    def test_forms(self):
        m = importlib.import_module("vault_withdraw_gate_115")
        for hexcode, op, want in [
            ("f30f58ca", "addss", 3.75), ("f30f59ca", "mulss", 3.125),
            ("f30f5cca", "subss", 1.25), ("f30f5dca", "minss", 1.25),
            ("f30f5eca", "divss", 2.0), ("f30f5fca", "maxss", 2.5),
        ]:
            row = dec(m, hexcode)
            self.assertEqual(row.op, op)
            mach = m.Machine(None)
            mach.xmm[1] = (0xDEADBEEF << 64) | f32(2.5)
            mach.xmm[2] = f32(1.25)
            mach.step(row)
            self.assertEqual(mach.xmm[1] & 0xFFFFFFFF, f32(want), op)
            self.assertEqual(mach.xmm[1] >> 64, 0xDEADBEEF, op)
if __name__ == "__main__":
    unittest.main()
