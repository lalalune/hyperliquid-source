import ast, io, json, math, unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "tools" / 'node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'
SRC = TOOL.read_text(encoding="utf-8")

def _load_helpers():
    tree = ast.parse(SRC)
    keep = [n for n in tree.body if isinstance(n, ast.FunctionDef)
            and n.name in ("_strict_json_loads", "_strict_json_load")]
    assert len(keep) == 2, "strict helpers missing"
    ns = {"json": json}
    exec(compile(ast.Module(body=keep, type_ignores=[]), str(TOOL), "exec"), ns)
    return ns

class StrictJsonLoadsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ns = _load_helpers()
        cls.loads = staticmethod(cls.ns["_strict_json_loads"])
        cls.load = staticmethod(cls.ns["_strict_json_load"])

    def test_normal_document_unchanged(self):
        doc = '{"a": [1, 2.5, "x", true, null], "b": {"c": -3}}'
        self.assertEqual(self.loads(doc), json.loads(doc))
        self.assertEqual(self.load(io.StringIO(doc)), json.loads(doc))

    def test_duplicate_keys_rejected(self):
        self.assertEqual(json.loads('{"a": 1, "a": 2}'), {"a": 2})  # old defect
        with self.assertRaises(json.JSONDecodeError):
            self.loads('{"a": 1, "a": 2}')
        with self.assertRaises(json.JSONDecodeError):
            self.loads('{"a": {"b": 1, "b": 2}}')

    def test_nonstandard_constants_rejected(self):
        for doc in ("NaN", "Infinity", "-Infinity", '{"a": NaN}'):
            self.assertTrue(math.isnan(json.loads("NaN")))  # old defect
            with self.assertRaises(json.JSONDecodeError):
                self.loads(doc)

    def test_overflow_rejected(self):
        self.assertEqual(json.loads("1e999"), float("inf"))  # old defect
        with self.assertRaises(json.JSONDecodeError):
            self.loads("1e999")
        with self.assertRaises(json.JSONDecodeError):
            self.loads("-1e999")

    def test_no_bare_json_load_sites_remain(self):
        tree = ast.parse(SRC)
        helper = set()
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name.startswith("_strict_json_"):
                helper.update(range(node.lineno, node.end_lineno + 1))
        bad = []
        for n in ast.walk(tree):
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and n.func.attr in ("loads", "load")
                    and isinstance(n.func.value, ast.Name) and n.func.value.id == "json"
                    and n.lineno not in helper):
                kw = {k.arg for k in n.keywords}
                roundtrip = bool(n.args and isinstance(n.args[0], ast.Call)
                                 and isinstance(n.args[0].func, ast.Attribute)
                                 and n.args[0].func.attr == "dumps")
                if not roundtrip and not {"object_pairs_hook", "parse_constant", "parse_float"} <= kw:
                    bad.append(n.lineno)
        self.assertEqual(bad, [])

if __name__ == "__main__":
    unittest.main()
