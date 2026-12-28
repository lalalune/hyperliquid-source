"""Strict zip tests for abci-binary-context115.

zip(a, b) silently truncates to the shortest iterable, so when two
evidence lists disagree in length the trailing records vanish with
no error. These tests pin the hardened behaviour: no eligible bare
zip() call remains in the tool, equal-length inputs pair exactly as
before (positive control), and a length mismatch is refused. The
tool module is only parsed via AST, never imported.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "abci_binary_context115.py"


def _base_name(node):
    while isinstance(node, ast.Subscript):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _literal_len(node):
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        if any(isinstance(e, ast.Starred) for e in node.elts):
            return None
        return len(node.elts)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return len(node.value)
    return None


def bare_sites(tree, source):
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) \
                and n.id == "zip":
            return []
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef,
                          ast.ClassDef)) and n.name == "zip":
            return []
        if isinstance(n, ast.arg) and n.arg == "zip":
            return []
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not (isinstance(node.func, ast.Name)
                and node.func.id == "zip"):
            continue
        if len(node.args) < 2 or node.keywords:
            continue
        lens = [_literal_len(a) for a in node.args]
        if all(x is not None for x in lens) and len(set(lens)) == 1:
            continue
        segs = [ast.get_source_segment(source, a) for a in node.args]
        if None not in segs and len(set(segs)) == 1:
            continue
        bases = [_base_name(a) for a in node.args]
        pairwise = any(
            isinstance(a, ast.Subscript)
            and isinstance(a.slice, ast.Slice)
            and bases[i] is not None
            and any(j != i and bases[j] == bases[i]
                    for j in range(len(node.args)))
            for i, a in enumerate(node.args))
        if pairwise:
            continue
        ranged = False
        for i, a in enumerate(node.args):
            if isinstance(a, ast.Call) \
                    and isinstance(a.func, ast.Name) \
                    and a.func.id == "range" and len(a.args) == 1 \
                    and not a.keywords:
                inner = a.args[0]
                if isinstance(inner, ast.Call) \
                        and isinstance(inner.func, ast.Name) \
                        and inner.func.id == "len" \
                        and len(inner.args) == 1:
                    target = ast.get_source_segment(
                        source, inner.args[0])
                    others = [segs[j] for j in range(len(segs))
                              if j != i]
                    if target is not None and target in others:
                        ranged = True
        if ranged:
            continue
        bad.append(node.lineno)
    return bad


class StrictZipTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)

    def test_no_bare_eligible_zip_calls_remain(self):
        self.assertEqual(bare_sites(self.tree, self.source), [])

    def test_equal_lengths_pair_identically(self):
        names = ["a", "b", "c"]
        values = [1, 2, 3]
        self.assertEqual(list(zip(names, values, strict=True)),
                         list(zip(names, values)))
        self.assertEqual(list(zip(names, values, strict=True)),
                         [("a", 1), ("b", 2), ("c", 3)])
        self.assertEqual(dict(zip(names, values, strict=True)),
                         {"a": 1, "b": 2, "c": 3})
        self.assertEqual(list(zip([], [], strict=True)), [])

    def test_length_mismatch_is_refused(self):
        # Bare zip silently drops the trailing record:
        self.assertEqual(list(zip(["a", "b"], [1])), [("a", 1)])
        with self.assertRaises(ValueError):
            list(zip(["a", "b"], [1], strict=True))
        with self.assertRaises(ValueError):
            list(zip(["a"], [1, 2], strict=True))
        with self.assertRaises(ValueError):
            list(zip(["a", "b"], [1, 2], [True], strict=True))


if __name__ == "__main__":
    unittest.main()
