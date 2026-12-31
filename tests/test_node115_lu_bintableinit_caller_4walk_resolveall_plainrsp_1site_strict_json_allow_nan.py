"""Guard the strict-json-allow-nan fix for tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py."""
import ast
import io
import json
import math
import unittest
from pathlib import Path

TARGET = Path(__file__).resolve().parents[1] / "tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py"


class StrictJsonAllowNanTest(unittest.TestCase):
    def test_no_unpinned_json_dump_sites(self):
        tree = ast.parse(TARGET.read_text(encoding="utf-8"))
        unpinned = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not (isinstance(func, ast.Attribute) and func.attr in ("dumps", "dump")
                    and isinstance(func.value, ast.Name) and func.value.id == "json"):
                continue
            keywords = {k.arg for k in node.keywords}
            if None in keywords:
                continue
            if "allow_nan" not in keywords:
                unpinned.append(node.lineno)
        self.assertEqual(unpinned, [])

    def test_default_emits_invalid_json_tokens(self):
        self.assertEqual(json.dumps({"x": float("nan")}), '{"x": NaN}')
        self.assertEqual(json.dumps({"x": float("inf")}), '{"x": Infinity}')
        self.assertEqual(json.dumps({"x": float("-inf")}), '{"x": -Infinity}')

    def test_pinned_rejects_non_finite_values(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                json.dumps({"x": value}, allow_nan=False)
            with self.assertRaises(ValueError):
                json.dump({"x": [value]}, io.StringIO(), allow_nan=False)

    def test_finite_values_byte_identical_positive_control(self):
        payload = {"b": [1, 2.5, -0.0], "a": {"ok": True, "none": None, "s": "x"}}
        self.assertEqual(json.dumps(payload), json.dumps(payload, allow_nan=False))
        buf_default, buf_pinned = io.StringIO(), io.StringIO()
        json.dump(payload, buf_default)
        json.dump(payload, buf_pinned, allow_nan=False)
        self.assertEqual(buf_default.getvalue(), buf_pinned.getvalue())
        self.assertEqual(json.loads(buf_pinned.getvalue()), payload)
        self.assertTrue(math.isfinite(2.5))


if __name__ == "__main__":
    unittest.main()
