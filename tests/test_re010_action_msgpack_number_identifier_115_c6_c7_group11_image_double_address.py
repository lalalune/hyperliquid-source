"""Guard for the image-double-address fix in tools/test_re010_action_msgpack_number_identifier_115_c6_c7_group11.py.

The fake image double ignored the requested address (or wrapped a
negative offset into the end of the blob), so code reading at the
wrong address still received the intended bytes and the test passed.
The double now validates the address range and raises AssertionError
outside the image.
"""
import ast, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "test_re010_action_msgpack_number_identifier_115_c6_c7_group11.py"

class Guard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)

    def test_double_validates_address(self):
        self.assertIn("raise AssertionError", self.source)
        self.assertIn("outside image", self.source)
    def test_bare_prefix_slice_gone(self):
        self.assertNotIn("return self.data[:n]", self.source)
        self.assertNotIn("return self.raw[:size]", self.source)
        self.assertNotIn("lambda a, n: code.ljust", self.source)
        self.assertNotIn("lambda data, va, size: raw", self.source)
    def test_negative_offset_wraps_without_guard(self):
        # Positive control for the defect class: an unguarded negative
        # offset slices from the end of the blob instead of failing.
        data = bytes(range(16))
        self.assertEqual(data[-4:-4 + 2], bytes([12, 13]))
        self.assertEqual(data[:2], bytes([0, 1]))  # prefix for any va

if __name__ == "__main__":
    unittest.main()
