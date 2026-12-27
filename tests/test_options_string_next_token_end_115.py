import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import options_string_parser_115 as m

class NextTokenEnd(unittest.TestCase):
    def test_nested_at_end(self):
        self.assertEqual(m.next_token("{x}", 0), (None, "x", None))
        self.assertEqual(m.next_token("{x}  ", 0), (None, "x", None))
    def test_nested_before_separator_unchanged(self):
        self.assertEqual(m.next_token("{x};b=2", 0), (None, "x", 3))
        self.assertEqual(m.parse("a={x};b=2"), (0, "", {"a": "x", "b": "2"}))
        self.assertEqual(m.parse("a={x}"), (0, "", {"a": "x"}))

if __name__ == "__main__":
    unittest.main()
