import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node115_indirect_triplet_insertion as mod
def op(code):
    return mod.decode(bytes.fromhex(code), 0x1000)[0]["mnemonic"]
class T(unittest.TestCase):
    def test_mandatory_prefix_forms(self):
        self.assertEqual(op("0f10c1"), "movups")
        self.assertEqual(op("660f10c1"), "movupd")
        self.assertEqual(op("f30f10c1"), "movss")
        self.assertEqual(op("f20f10c1"), "movsd")
        self.assertEqual(op("66f30f10c1"), "movss")
        self.assertEqual(op("f3660f10c1"), "movss")
        self.assertEqual(op("2e0f10c1"), "movups")
        self.assertEqual(op("480f10c1"), "movups")
        self.assertEqual(op("0f28c1"), "movaps")
        self.assertEqual(op("660f28c1"), "movapd")
        self.assertEqual(op("660f29c1"), "movapd")
        self.assertEqual(op("0f57c1"), "xorps")
        self.assertEqual(op("660f57c1"), "xorpd")
    def test_fault_forms_refused(self):
        for code in ["f20f28c1", "f30f28c1", "f20f57c1", "f30f57c1",
                     "f00f10c1", "670f1000", "2e" * 12 + "660f10c1"]:
            with self.assertRaises(Exception, msg=code):
                op(code)
if __name__ == "__main__":
    unittest.main()
