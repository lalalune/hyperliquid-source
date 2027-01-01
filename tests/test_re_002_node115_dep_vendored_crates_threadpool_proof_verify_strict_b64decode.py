import ast, base64, binascii, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-dep-vendored-crates-threadpool-proof/verify.py'

class StrictB64decodeTest(unittest.TestCase):
    def test_every_b64decode_validates(self):
        calls = [n for n in ast.walk(ast.parse(TARGET.read_text(encoding="utf-8")))
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and n.func.attr == "b64decode"]
        self.assertTrue(calls)
        for call in calls:
            kw = {k.arg: k.value for k in call.keywords}
            self.assertIn("validate", kw)
            self.assertIs(kw["validate"].value, True)

    def test_non_alphabet_is_refused_not_discarded(self):
        # Without validate=True the "!" is silently discarded.
        self.assertEqual(base64.b64decode("aGVs!bG8="), b"hello")
        with self.assertRaises(binascii.Error):
            base64.b64decode("aGVs!bG8=", validate=True)

    def test_canonical_positive_control(self):
        self.assertEqual(base64.b64decode("aGVsbG8=", validate=True), b"hello")
        self.assertEqual(
            base64.b64decode("".join("aGVs\nbG8=".split()), validate=True), b"hello")

if __name__ == "__main__":
    unittest.main()
