import ast, fnmatch, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_prior_corpus.py'

class StrictFnmatchTest(unittest.TestCase):
    def test_no_plain_fnmatch_calls(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute)
                 and n.func.attr == "fnmatch"
                 and isinstance(n.func.value, ast.Name)
                 and n.func.value.id == "fnmatch"]
        self.assertEqual(calls, [])

    def test_case_sensitive_regardless_of_host(self):
        # fnmatch.fnmatch normcases per host OS (case-insensitive on
        # Windows); fnmatchcase never folds case on any host.
        self.assertFalse(fnmatch.fnmatchcase("pkt/Records.JSON", "*/records.json"))
        self.assertFalse(fnmatch.fnmatchcase("PKT/records.json", "pkt/records.json"))

    def test_exact_case_unchanged(self):
        self.assertTrue(fnmatch.fnmatchcase("pkt/records.json", "*/records.json"))
        self.assertTrue(fnmatch.fnmatchcase("pkt", "pkt"))
        self.assertFalse(fnmatch.fnmatchcase("pkt/other.json", "*/records.json"))

if __name__ == "__main__":
    unittest.main()
