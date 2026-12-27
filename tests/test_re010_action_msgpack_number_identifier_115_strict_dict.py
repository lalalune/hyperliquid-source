"""Strict dict-construction tests for re010-action-msgpack-number-identifier-115.

dict(pairs) silently keeps only the last value for a duplicated key,
so two evidence records sharing a key collapse into one with no error
and the earlier record vanishes from the index. These tests pin the
hardened behaviour: no bare pairs-construction dict(...) site remains
outside the strict_dict helper, unique-key pairs (generator, list and
zip forms, empty included) build exactly the same dict in the same
order (positive control), and a duplicate key is refused. The helper
is extracted via AST so the tool module (possible top-level side
effects) is never imported.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "re010_action_msgpack_number_identifier_115.py"


def load_helper(tree, source):
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "strict_dict":
            ns = {}
            exec(ast.get_source_segment(source, node), ns)
            return ns["strict_dict"]
    raise AssertionError("strict_dict helper not found")


def _distinct_consts(elts):
    vals = [e.value for e in elts if isinstance(e, ast.Constant)]
    return len(vals) == len(elts) and len(set(vals)) == len(vals)


def _is_pairs_arg(arg):
    if isinstance(arg, (ast.GeneratorExp, ast.ListComp, ast.SetComp)):
        elt = arg.elt
        if isinstance(elt, ast.Tuple) and len(elt.elts) != 2:
            return False
        if isinstance(elt, ast.Tuple) and len(arg.generators) == 1:
            gen = arg.generators[0]
            if isinstance(gen.target, ast.Tuple) and len(gen.target.elts) == 2                     and isinstance(elt.elts[0], ast.Name)                     and isinstance(gen.target.elts[0], ast.Name)                     and elt.elts[0].id == gen.target.elts[0].id                     and isinstance(gen.iter, ast.Call)                     and isinstance(gen.iter.func, ast.Attribute)                     and gen.iter.func.attr == "items":
                return False
        return True
    if isinstance(arg, (ast.List, ast.Tuple)):
        if not (arg.elts and all(
                isinstance(e, ast.Tuple) and len(e.elts) == 2
                for e in arg.elts)):
            return False
        return not _distinct_consts([e.elts[0] for e in arg.elts])
    if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name)             and arg.func.id == "zip" and len(arg.args) >= 2             and not arg.keywords:
        first = arg.args[0]
        if isinstance(first, (ast.List, ast.Tuple))                 and _distinct_consts(first.elts):
            return False
        return True
    return False


def bare_sites(tree):
    bad = []

    def visit(node, in_helper):
        if isinstance(node, ast.FunctionDef) and node.name == "strict_dict":
            in_helper = True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)                 and node.func.id == "dict" and len(node.args) == 1                 and not node.keywords and _is_pairs_arg(node.args[0])                 and not in_helper:
            bad.append(node.lineno)
        for child in ast.iter_child_nodes(node):
            visit(child, in_helper)

    visit(tree, False)
    return bad


class StrictDictTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)
        cls.strict_dict = staticmethod(load_helper(cls.tree, cls.source))

    def test_no_bare_pairs_dict_sites_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_unique_pairs_build_identical_dict(self):
        pairs = [("a", 1), ("b", 2), (3, "c")]
        self.assertEqual(self.strict_dict(pairs), dict(pairs))
        self.assertEqual(list(self.strict_dict(pairs)), ["a", "b", 3])
        self.assertEqual(
            self.strict_dict((k, v) for k, v in pairs), dict(pairs))
        self.assertEqual(
            self.strict_dict(zip(["a", "b"], [1, 2])), {"a": 1, "b": 2})
        self.assertEqual(self.strict_dict([]), {})

    def test_duplicate_key_is_refused(self):
        # dict() itself silently keeps only the last value:
        self.assertEqual(dict([("a", 1), ("a", 2)]), {"a": 2})
        for pairs in [[("a", 1), ("a", 2)],
                      [("a", 1), ("b", 2), ("a", 3)],
                      [(1, "x"), (True, "y")]]:
            with self.assertRaises(ValueError):
                self.strict_dict(pairs)
        with self.assertRaises(ValueError):
            self.strict_dict(zip(["a", "a"], [1, 2]))

    def test_unhashable_key_still_raises_type_error(self):
        with self.assertRaises(TypeError):
            self.strict_dict([(["a"], 1)])


if __name__ == "__main__":
    unittest.main()
