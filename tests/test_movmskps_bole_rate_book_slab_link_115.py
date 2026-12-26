import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bole_rate115 as bole  # noqa: E402
import book_slab_link_115 as slab  # noqa: E402
VA = 0x1000
MODULES = (bole, slab)
def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)
def run(mod, code, xmm0=0):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0xFFFFFFFFFFFFFFFF] * 16
    emu.xmm = [0] * 16
    emu.xmm[0] = xmm0
    emu.xmm[9] = xmm0
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row
class MovmskpsTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            row = decode(mod, bytes.fromhex("0f50c8"))
            self.assertEqual((row.op, row.width, row.size), ("movmskps", 4, 3))
            self.assertEqual((row.a, row.b), (("r", 1), ("x", 0)))
            row = decode(mod, bytes.fromhex("440f50c0"))
            self.assertEqual((row.op, row.a, row.b), ("movmskps", ("r", 8), ("x", 0)))
            row = decode(mod, bytes.fromhex("410f50c9"))
            self.assertEqual((row.op, row.a, row.b), ("movmskps", ("r", 1), ("x", 9)))
            for code in ("f20f50c8", "f30f50c8", "0f5003"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            self.assertEqual(decode(mod, bytes.fromhex("660f50c8")).op, "movmskpd")
    def test_movmskps_collects_lane_signs(self):
        # lanes (low->high) signs 1,0,1,1 -> mask 0b1101; dest zero-extended
        xmm = (0x80000000) | (0x7FFFFFFF << 32) | (0xFFFFFFFF << 64) | (0x80000001 << 96)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("0f50c8"), xmm0=xmm)
            self.assertEqual(emu.regs[1], 0b1101)
            self.assertEqual(emu.xmm[0], xmm)
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.of and emu.pf and emu.af)
            emu, _ = run(mod, bytes.fromhex("440f50c0"), xmm0=0)
            self.assertEqual(emu.regs[8], 0)
            emu, _ = run(mod, bytes.fromhex("0f50c8"), xmm0=(1 << 128) - 1)
            self.assertEqual(emu.regs[1], 0b1111)
if __name__ == "__main__":
    unittest.main()
