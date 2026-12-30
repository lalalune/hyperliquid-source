import ast
import re
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/re11_storage_account_extcodecopy115.py'
_NUM_SPEC = re.compile(r"^[#0\- +]*\d*(?:\.\d+)?[xXdobc%]$")


def _elt_clean(elt):
    if isinstance(elt, ast.Constant):
        return isinstance(elt.value, str) and not any(
            ch in elt.value for ch in ",\t\n\r")
    if isinstance(elt, ast.Call) and isinstance(elt.func, ast.Name) \
            and elt.func.id in ("hex", "bin", "oct"):
        return True
    if isinstance(elt, ast.JoinedStr):
        for v in elt.values:
            if isinstance(v, ast.Constant):
                if any(ch in str(v.value) for ch in ",\t\n\r"):
                    return False
            elif isinstance(v, ast.FormattedValue):
                spec = ""
                if v.format_spec is not None:
                    spec = "".join(str(p.value) for p in v.format_spec.values
                                   if isinstance(p, ast.Constant))
                if not _NUM_SPEC.match(spec):
                    return False
            else:
                return False
        return True
    if isinstance(elt, ast.BinOp) and isinstance(elt.op, ast.Mod) \
            and isinstance(elt.left, ast.Constant) \
            and isinstance(elt.left.value, str):
        fmt = elt.left.value
        if any(ch in fmt for ch in ",\t\n\r"):
            return False
        convs = re.findall(r"%(?:\([^)]*\))?[#0\- +]*\d*(?:\.\d+)?([a-zA-Z%])", fmt)
        return bool(convs) and all(c in "xXdobiu%" for c in convs)
    if isinstance(elt, ast.IfExp):
        return _elt_clean(elt.body) and _elt_clean(elt.orelse)
    return False


def qualifying(node):
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "join" and not node.keywords
            and len(node.args) == 1
            and isinstance(node.func.value, ast.Constant)
            and node.func.value.value == ","):
        return False
    arg = node.args[0]
    if isinstance(arg, (ast.Name, ast.Subscript, ast.Attribute)):
        return True
    if isinstance(arg, (ast.GeneratorExp, ast.ListComp, ast.SetComp)):
        return not _elt_clean(arg.elt)
    if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name):
        return arg.func.id in ("sorted", "list", "tuple", "map", "reversed") \
            or arg.func.id.endswith(("_fields", "_parts", "_names", "_values"))
    return False


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_join_fields_strict":
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]),
                         str(TOOL), "exec"), namespace)
            return namespace["_join_fields_strict"]
    raise AssertionError("_join_fields_strict helper not found in " + str(TOOL))


class StrictCommaJoinTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.join = staticmethod(load_helper())

    def test_no_bare_comma_join_of_fields_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        helper_ids = {id(n) for fn in tree.body
                      if isinstance(fn, ast.FunctionDef)
                      and fn.name == "_join_fields_strict"
                      for n in ast.walk(fn)}
        self.assertEqual([n for n in ast.walk(tree)
                          if qualifying(n) and id(n) not in helper_ids], [])

    def test_clean_fields_join_identically(self):
        fields = ["alpha", "beta-1", "0x2a", ""]
        self.assertEqual(self.join(fields), ",".join(fields))
        self.assertEqual(self.join([]), "")
        self.assertEqual(self.join(["only"]), "only")
        self.assertEqual(self.join(f for f in fields), ",".join(fields))
        self.assertEqual(self.join(["has spaces and: colons", "x|y"]),
                         "has spaces and: colons,x|y")

    def test_embedded_separator_refused_not_shifted(self):
        # Defect shown: a plain comma-join embeds a comma inside a
        # computed field, so the joined text reads back as an extra
        # field and is indistinguishable from a different field list.
        self.assertEqual(",".join(["a,b", "c"]), ",".join(["a", "b,c"]))
        with self.assertRaises(ValueError):
            self.join(["a,b", "c"])
        with self.assertRaises(ValueError):
            self.join(["a\tb"])
        with self.assertRaises(ValueError):
            self.join(["a\nb"])
        with self.assertRaises(ValueError):
            self.join(["trailing\r"])


if __name__ == "__main__":
    unittest.main()
