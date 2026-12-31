import pathlib, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re003_x86_115_check as mod  # noqa: E402
def key(code):
    return mod.prefix_key(bytes.fromhex(code))
class T(unittest.TestCase):
    def test_prefix_keys(self):
        self.assertEqual(key("0f8402000000"), "0f8402")
        self.assertEqual(key("2e0f8402000000"), "0f8402")
        self.assertEqual(key("3e0f8402000000"), "0f8402")
        self.assertEqual(key("6489c8"), "89c8")
        self.assertEqual(key("6589c8"), "89c8")
        self.assertEqual(key("678b03"), "8b03")
        self.assertEqual(key("2689c8"), "89c8")
        self.assertEqual(key("3689c8"), "89c8")
        self.assertEqual(key("486689c8"), "89c8")
        self.assertEqual(key("664889c8"), "89c8")
        self.assertEqual(key("f30f10c1"), "0f10c1")
        self.assertEqual(key("2e2e2e"), "")
if __name__ == "__main__":
    unittest.main()
