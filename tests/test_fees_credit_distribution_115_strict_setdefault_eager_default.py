"""Tests for strict-setdefault-eager-default in tools/fees_credit_distribution_115.py.

dict.setdefault(key, factory()) evaluates factory() on every call,
even when the key is already present and the value is discarded, so
the factory side effects (RNG draws, recomputation) happen anyway.
The tool now guards the insertion. Source is checked by AST so the
tool module-level setup is not executed; behaviour controls use the
same guarded-insertion pattern.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/fees_credit_distribution_115.py'
CTOR = {"set","list","dict","Counter","defaultdict","bytearray","bytes","tuple","frozenset","len","str","int","bool"}

def eager_sites(tree):
    for node in ast.walk(tree):
        for ch in ast.iter_child_nodes(node):
            ch._parent = node
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "setdefault" and isinstance(getattr(node, "_parent", None), ast.Expr) and len(node.args) == 2 and isinstance(node.args[1], ast.Call):
            fn = node.args[1].func
            name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", "")
            if name not in CTOR:
                out.append(node)
    return out

class StrictSetdefaultTest(unittest.TestCase):
    def test_no_eager_statement_setdefault_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        self.assertEqual(eager_sites(tree), [])

    def test_positive_controls_guarded_insertion(self):
        calls = []
        def factory():
            calls.append(1)
            return "built"
        cache = {"present": "kept"}
        if "present" not in cache:
            cache["present"] = factory()
        self.assertEqual(cache, {"present": "kept"})
        self.assertEqual(calls, [])
        if "missing" not in cache:
            cache["missing"] = factory()
        self.assertEqual(cache["missing"], "built")
        self.assertEqual(calls, [1])

    def test_eager_form_calls_factory_anyway(self):
        calls = []
        cache = {"present": "kept"}
        cache.setdefault("present", calls.append(1) or "built")
        self.assertEqual(cache, {"present": "kept"})
        self.assertEqual(calls, [1])

if __name__ == "__main__":
    unittest.main()
