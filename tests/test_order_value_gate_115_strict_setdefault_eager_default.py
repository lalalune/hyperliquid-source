"""Strict eager-default regression tests for tools/order_value_gate_115.py.

The tool module is not imported (it needs the node #115 binary and sibling
tools); the helper is extracted by AST and exercised directly, and the
rewritten call site is checked in the source text.
"""
import ast
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "tools/order_value_gate_115.py"
HELPER = "_lazy_setdefault"
OLD_SITE = 'swept.setdefault(extent, {insn.va for insn in sweep(image, *extent)})'
NEW_SITE = '_lazy_setdefault(swept, extent, lambda: {insn.va for insn in sweep(image, *extent)})'


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == HELPER:
            namespace = {}
            exec(compile(ast.Module(body=[node], type_ignores=[]), str(TOOL), "exec"), namespace)
            return namespace[HELPER]
    raise AssertionError("helper %s not found in %s" % (HELPER, TOOL))


class EagerDefaultTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fn = staticmethod(load_helper())
        cls.source = TOOL.read_text(encoding="utf-8")

    def test_helper_defined_once(self):
        self.assertEqual(self.source.count("def " + HELPER + "("), 1)

    def test_site_rewritten(self):
        self.assertIn(NEW_SITE, self.source)
        self.assertNotIn(OLD_SITE, self.source)

    def test_present_key_never_builds_default(self):
        calls = []
        def factory():
            calls.append(1)
            return {"rebuilt"}
        cache = {"extent": {"cached"}}
        self.assertEqual(self.fn(cache, "extent", factory), {"cached"})
        self.assertEqual(calls, [])
        self.assertEqual(cache, {"extent": {"cached"}})

    def test_absent_key_builds_and_stores_default(self):
        calls = []
        def factory():
            calls.append(1)
            return {"built"}
        cache = {}
        self.assertEqual(self.fn(cache, "extent", factory), {"built"})
        self.assertEqual(cache, {"extent": {"built"}})
        self.assertEqual(self.fn(cache, "extent", factory), {"built"})
        self.assertEqual(calls, [1])

    def test_old_eager_default_rebuilds_on_present_key(self):
        # Counterexample: the pre-fix shape builds the default argument on
        # every call, cached key or not.
        calls = []
        def build():
            calls.append(1)
            return {"rebuilt"}
        cache = {"extent": {"cached"}}
        self.assertEqual(cache.setdefault("extent", build()), {"cached"})
        self.assertEqual(calls, [1])


if __name__ == "__main__":
    unittest.main()
