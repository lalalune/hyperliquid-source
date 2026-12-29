import ast
import json
import math
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/writable_file_writer_writebufferedwithchecksum115.py'


class JsonAllowNanTest(unittest.TestCase):
    def test_no_bare_json_write_site(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        sites = 0
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("dumps", "dump")
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "json"
            ):
                sites += 1
                kw = [k for k in node.keywords if k.arg == "allow_nan"]
                self.assertEqual(len(kw), 1, "bare json write site at line %s" % node.lineno)
                self.assertIs(kw[0].value.value, False)
        self.assertGreaterEqual(sites, 5)

    def test_finite_values_serialize_identically(self):
        packet = {"count": 3, "ratio": 0.25, "ok": True, "name": "x", "items": [1, 2.5, None]}
        self.assertEqual(
            json.dumps(packet, sort_keys=True, allow_nan=False),
            json.dumps(packet, sort_keys=True),
        )

    def test_non_finite_values_refused(self):
        # Counterexample: the old bare call emitted invalid JSON tokens.
        self.assertIn("NaN", json.dumps({"x": math.nan}))
        self.assertIn("Infinity", json.dumps({"x": math.inf}))
        for bad in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                json.dumps({"x": bad}, allow_nan=False)
            with self.assertRaises(ValueError):
                json.dumps({"nested": [1, {"y": bad}]}, allow_nan=False)


if __name__ == "__main__":
    unittest.main()
