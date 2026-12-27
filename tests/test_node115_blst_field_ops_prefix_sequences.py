import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node115_blst_field_ops as mod  # noqa: E402
def dec(code):
    return mod.decode(bytes.fromhex(code) + b"\x90" * 16, mod.CODE_BASE)
class T(unittest.TestCase):
    def test_prefix_sequences_decode(self):
        for code, op, ln in (("98", "cbw", 1), ("6698", "cbw", 2),
                             ("666698", "cbw", 3), ("2e98", "cbw", 2),
                             ("486698", "cbw", 3), ("664898", "cbw", 3),
                             ("f398", "cbw", 2), ("2e01c8", "alu", 3),
                             ("6401c8", "alu", 3), ("6701c8", "alu", 3),
                             ("f301c8", "alu", 3), ("2e0f44c1", "cmov", 4),
                             ("f3c3", "ret", 2)):
            d = dec(code)
            self.assertEqual((d.op, d.length), (op, ln), code)
        self.assertEqual(dec("486698").args, (16,))
        self.assertEqual(dec("664898").args, (64,))
    def test_fault_forms_refused(self):
        for code in ("6689c8", "670103", "640103", "f001c8",
                     "2e" * 14 + "01c8"):
            with self.assertRaises(Exception, msg=code):
                dec(code)
if __name__ == "__main__":
    unittest.main()
