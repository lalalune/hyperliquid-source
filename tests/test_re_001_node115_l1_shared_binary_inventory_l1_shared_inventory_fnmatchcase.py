import ast, fnmatch, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_inventory.py'
class FnmatchCaseTest(unittest.TestCase):
    def test_no_case_folding_fnmatch_calls(self):
        tree = ast.parse(TARGET.read_text(encoding="utf-8"))
        plain = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == "fnmatch"
                 and isinstance(n.func.value, ast.Name) and n.func.value.id == "fnmatch"]
        cased = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == "fnmatchcase"
                 and isinstance(n.func.value, ast.Name) and n.func.value.id == "fnmatch"]
        self.assertEqual(plain, [])
        self.assertTrue(cased)
    def test_case_is_significant(self):
        self.assertTrue(fnmatch.fnmatchcase("src/OrderBook.rs", "src/*.rs"))
        self.assertFalse(fnmatch.fnmatchcase("src/OrderBook.RS", "src/*.rs"))
        self.assertFalse(fnmatch.fnmatchcase("SRC/orderbook.rs", "src/*.rs"))
    def test_canonical_positive_controls(self):
        self.assertTrue(fnmatch.fnmatchcase("l1/src/main.rs", "l1/src/*.rs"))
        self.assertTrue(fnmatch.fnmatchcase("records.json", "*.json"))
        self.assertFalse(fnmatch.fnmatchcase("records.json.gz", "*.json"))
if __name__ == "__main__":
    unittest.main()
