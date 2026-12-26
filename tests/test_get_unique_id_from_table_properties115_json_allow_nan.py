"""JSON allow_nan tests for get-unique-id-from-table-properties115.

json.dumps without allow_nan=False writes NaN/Infinity tokens
that are not valid JSON (RFC 8259), so a strict downstream
parser rejects or misparses the packet instead of the writer
failing loudly. These tests pin the hardened behaviour: every
json.dumps/json.dump site names allow_nan=False, finite packet
values serialize byte-identically (positive control), and
non-finite values raise ValueError.
"""
import ast
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "get_unique_id_from_table_properties115.py"


def bare_sites(tree):
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if not (isinstance(f, ast.Attribute)
                and f.attr in ("dump", "dumps")
                and isinstance(f.value, ast.Name)
                and f.value.id == "json"):
            continue
        kws = {k.arg: k.value for k in node.keywords}
        an = kws.get("allow_nan")
        if not (isinstance(an, ast.Constant) and an.value is False):
            bad.append((node.lineno, f.attr))
    return bad


class JsonAllowNanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_bare_json_write_sites_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_finite_values_serialize_identically(self):
        packet = {"a": 1, "b": 2.5, "c": [0, -0.0, 1e308],
                   "d": "text", "e": None, "f": True}
        self.assertEqual(
            json.dumps(packet, sort_keys=True, allow_nan=False),
            json.dumps(packet, sort_keys=True))
        self.assertEqual(
            json.loads(json.dumps(packet, allow_nan=False)),
            packet)

    def test_non_finite_values_rejected(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                json.dumps({"x": bad}, allow_nan=False)
            with self.assertRaises(ValueError):
                json.dumps([1, {"y": [bad]}], allow_nan=False)


if __name__ == "__main__":
    unittest.main()
