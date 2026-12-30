import ast
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'


def is_call(node, typ):
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "isinstance" and not node.keywords
            and len(node.args) == 2 and isinstance(node.args[1], ast.Name)
            and node.args[1].id == typ
            and isinstance(node.args[0], (ast.Name, ast.Attribute, ast.Subscript)))


def unguarded(src):
    tree = ast.parse(src)
    parents = {}
    for node in ast.walk(tree):
        for ch in ast.iter_child_nodes(node):
            parents[id(ch)] = node
    out = []
    for node in ast.walk(tree):
        if not is_call(node, "int"):
            continue
        arg = ast.get_source_segment(src, node.args[0])
        guarded = False
        cur = node
        while id(cur) in parents:
            cur = parents[id(cur)]
            if isinstance(cur, ast.BoolOp) and isinstance(cur.op, ast.And):
                for v in cur.values:
                    if (isinstance(v, ast.UnaryOp) and isinstance(v.op, ast.Not)
                            and is_call(v.operand, "bool")
                            and ast.get_source_segment(src, v.operand.args[0]) == arg):
                        guarded = True
                break
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                break
        if not guarded:
            out.append(node)
    return out


def strict_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


class IsinstanceIntBoolTest(unittest.TestCase):
    def test_no_unguarded_isinstance_int_remains(self):
        self.assertEqual(unguarded(TOOL.read_text(encoding="utf-8")), [])

    def test_real_ints_still_accepted(self):
        for v in (0, 1, -1, 115, 2**64):
            self.assertTrue(strict_int(v))
            self.assertEqual(strict_int(v), isinstance(v, int))

    def test_bools_refused_not_treated_as_int(self):
        # Defect shown: bool subclasses int, so a JSON true/false passes an
        # integer-field check and is then used as 1/0 instead of rejected.
        self.assertTrue(isinstance(True, int))
        self.assertTrue(isinstance(False, int))
        self.assertFalse(strict_int(True))
        self.assertFalse(strict_int(False))

    def test_non_ints_still_refused(self):
        for v in (1.0, "1", None, [1], {"a": 1}):
            self.assertFalse(strict_int(v))


if __name__ == "__main__":
    unittest.main()
