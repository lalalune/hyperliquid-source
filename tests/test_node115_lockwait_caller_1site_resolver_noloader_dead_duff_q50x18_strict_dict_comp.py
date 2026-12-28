"""Strict dict-comprehension tests for node115-lockwait-caller-1site-resolver-noloader-dead-duff-q50x18.

A dict comprehension {k: v for ...} silently keeps only the last
value for a duplicated key, so two evidence records sharing a key
collapse into one with no error and the earlier record vanishes from
the index. These tests pin the hardened behaviour: no eligible bare
dict comprehension remains outside the strict_dict_comp helper,
unique-key pairs build exactly the same dict in the same order as
the comprehension form (positive control), and a duplicate key is
refused. The helper is extracted via AST so the tool module
(possible top-level side effects) is never imported.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py"


def load_helper(tree, source):
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "strict_dict_comp":
            ns = {}
            exec(ast.get_source_segment(source, node), ns)
            return ns["strict_dict_comp"]
    raise AssertionError("strict_dict_comp helper not found")


def _target_names(target):
    return {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}


def _key_is_name(key, name):
    return isinstance(key, ast.Name) and key.id == name


def _key_tuple_contains(key, name):
    return isinstance(key, ast.Tuple) and any(
        _key_is_name(e, name) for e in key.elts)


def _distinct_consts(elts):
    vals = [e.value for e in elts if isinstance(e, ast.Constant)]
    return len(vals) == len(elts) and len(set(vals)) == len(vals)


def _provably_unique(node):
    if len(node.generators) != 1:
        return False
    gen = node.generators[0]
    key, it, target = node.key, gen.iter, gen.target
    while isinstance(it, ast.Call) and isinstance(it.func, ast.Name) \
            and it.func.id in ("sorted", "reversed", "list", "tuple") \
            and len(it.args) == 1 and not it.keywords:
        it = it.args[0]
    if isinstance(target, ast.Name) and _key_is_name(key, target.id):
        if isinstance(it, (ast.List, ast.Tuple, ast.Set)) \
                and _distinct_consts(it.elts):
            return True
        if isinstance(it, ast.Dict) and _distinct_consts(
                [k for k in it.keys if k is not None]) \
                and all(k is not None for k in it.keys):
            return True
    if isinstance(target, ast.Tuple) and isinstance(it, (ast.List, ast.Tuple)) \
            and it.elts and all(isinstance(e, ast.Tuple)
                                and len(e.elts) == len(target.elts)
                                for e in it.elts):
        for i, t in enumerate(target.elts):
            if isinstance(t, ast.Name) and _key_is_name(key, t.id) \
                    and _distinct_consts([e.elts[i] for e in it.elts]):
                return True
    if isinstance(it, ast.Call) and isinstance(it.func, ast.Attribute) \
            and it.func.attr in ("items", "keys"):
        if it.func.attr == "items" and isinstance(target, ast.Tuple) \
                and target.elts and isinstance(target.elts[0], ast.Name) \
                and _key_is_name(key, target.elts[0].id):
            return True
        if it.func.attr == "keys" and isinstance(target, ast.Name) \
                and _key_is_name(key, target.id):
            return True
    if isinstance(it, ast.Call) and isinstance(it.func, ast.Name) \
            and it.func.id == "enumerate" \
            and isinstance(target, ast.Tuple) and target.elts \
            and isinstance(target.elts[0], ast.Name):
        name = target.elts[0].id
        if _key_is_name(key, name) or _key_tuple_contains(key, name):
            return True
    if isinstance(it, ast.Call) and isinstance(it.func, ast.Name) \
            and it.func.id == "range" and isinstance(target, ast.Name):
        if _key_is_name(key, target.id) \
                or _key_tuple_contains(key, target.id):
            return True
    is_set_iter = isinstance(it, (ast.Set, ast.SetComp)) or (
        isinstance(it, ast.Call) and isinstance(it.func, ast.Name)
        and it.func.id in ("set", "frozenset"))
    if is_set_iter and isinstance(target, ast.Name) \
            and _key_is_name(key, target.id):
        return True
    return False


def bare_sites(tree):
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.DictComp):
            continue
        if any(g.is_async for g in node.generators):
            continue
        if isinstance(node.key, ast.Constant):
            continue
        if any(isinstance(n, ast.NamedExpr) for n in ast.walk(node.key)):
            continue
        bound = set()
        for g in node.generators:
            bound |= _target_names(g.target)
        key_names = {n.id for n in ast.walk(node.key)
                      if isinstance(n, ast.Name)}
        if not (key_names & bound):
            continue
        if _provably_unique(node):
            continue
        bad.append(node.lineno)
    return bad


class StrictDictCompTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)
        cls.strict_dict_comp = staticmethod(load_helper(cls.tree, cls.source))

    def test_no_bare_eligible_dict_comprehensions_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_unique_keys_build_identical_dict(self):
        records = [{"id": "a", "v": 1}, {"id": "b", "v": 2},
                   {"id": "c", "v": 3}]
        expected = {r["id"]: r for r in records}
        got = self.strict_dict_comp((r["id"], r) for r in records)
        self.assertEqual(got, expected)
        self.assertEqual(list(got), ["a", "b", "c"])
        pairs = [("a", 1), ("b", 2)]
        self.assertEqual(
            self.strict_dict_comp((k, v * 2) for k, v in pairs),
            {k: v * 2 for k, v in pairs})
        self.assertEqual(self.strict_dict_comp((k, v) for k, v in []), {})

    def test_duplicate_key_is_refused(self):
        records = [{"id": "a", "v": 1}, {"id": "a", "v": 2}]
        # The bare comprehension silently keeps only the last record:
        self.assertEqual({r["id"]: r for r in records},
                         {"a": {"id": "a", "v": 2}})
        with self.assertRaises(ValueError):
            self.strict_dict_comp((r["id"], r) for r in records)
        with self.assertRaises(ValueError):
            self.strict_dict_comp((k, v) for k, v in
                                  [("a", 1), ("b", 2), ("a", 3)])

    def test_unhashable_key_still_raises_type_error(self):
        with self.assertRaises(TypeError):
            self.strict_dict_comp((["a"], 1) for _ in [0])


if __name__ == "__main__":
    unittest.main()
