import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_tls_state_continue.py'

class StrictErrorsReplaceTest(unittest.TestCase):
    def test_no_replace_or_ignore_errors_keyword(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        bad = []
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                for k in n.keywords:
                    if k.arg == "errors" and isinstance(k.value, ast.Constant) and k.value.value in ("replace", "ignore"):
                        bad.append(n.lineno)
        self.assertEqual(bad, [])

    def test_replace_silently_mangles_invalid_bytes(self):
        self.assertEqual(b"path\xff.rs".decode(errors="replace"), "path\ufffd.rs")

    def test_strict_refuses_invalid_bytes(self):
        with self.assertRaises(UnicodeDecodeError):
            b"path\xff.rs".decode(errors="strict")

    def test_valid_text_unchanged(self):
        self.assertEqual("plain/path.rs".encode().decode(errors="strict"), "plain/path.rs")

if __name__ == "__main__":
    unittest.main()
