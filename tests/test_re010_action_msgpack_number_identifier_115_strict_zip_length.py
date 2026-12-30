import ast
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/re010_action_msgpack_number_identifier_115.py'


def qualifying(node):
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "zip"):
        return False
    if node.keywords or len(node.args) < 2:
        return False
    for a in node.args:
        if isinstance(a, (ast.Name, ast.Attribute)):
            continue
        if isinstance(a, ast.Subscript) and not isinstance(a.slice, ast.Slice):
            continue
        return False
    return True


class StrictZipLengthTest(unittest.TestCase):
    def test_no_bare_parallel_zip_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        self.assertEqual([n for n in ast.walk(tree) if qualifying(n)], [])

    def test_equal_lengths_pair_identically(self):
        left = ["a", "b", "c"]
        right = [1, 2, 3]
        self.assertEqual(list(zip(left, right, strict=True)),
                         list(zip(left, right)))
        self.assertEqual(list(zip(left, right, strict=True)),
                         [("a", 1), ("b", 2), ("c", 3)])

    def test_mismatched_lengths_refused_not_truncated(self):
        # Defect shown: bare zip() silently drops the tail of the longer
        # parallel sequence, so a mismatched table/expected pairing looks
        # like a clean shorter pairing instead of failing.
        self.assertEqual(list(zip(["a", "b", "c"], [1, 2])),
                         [("a", 1), ("b", 2)])
        with self.assertRaises(ValueError):
            list(zip(["a", "b", "c"], [1, 2], strict=True))
        with self.assertRaises(ValueError):
            list(zip(["a", "b"], [1, 2, 3], strict=True))


if __name__ == "__main__":
    unittest.main()
