"""Tests for strict-isdigit in tools/node_runtime_cli_validators_115.py.

str.isdigit() accepts non-ASCII digits: Arabic-Indic digits such as
'\u0661\u0662' (which int() then also accepts, silently mapping a
lookalike onto a canonical ASCII number) and digit-like characters
such as superscript two '\u00b2' (which int() rejects, so a value
that passed the isdigit() gate crashes downstream). The tool now
requires ASCII before isdigit(). Source is checked by AST so the
tool module-level setup is not executed; behaviour controls use the
same guarded predicate.
"""
import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node_runtime_cli_validators_115.py'

def unguarded_isdigit(tree, src):
    for node in ast.walk(tree):
        for ch in ast.iter_child_nodes(node):
            ch._parent = node
    out = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "isdigit" and not node.args):
            continue
        recv = ast.get_source_segment(src, node.func.value)
        # call receivers (e.g. peek()) and bytes receivers are out of scope
        if isinstance(node.func.value, ast.Call) and getattr(node.func.value.func, "attr", "") not in ("replace", "lstrip", "rstrip", "strip", "removeprefix", "removesuffix"):
            continue
        cur, ok = node, False
        while getattr(cur, "_parent", None) is not None:
            cur = cur._parent
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Module)):
                break
            for x in ast.walk(cur):
                if (isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute)
                        and x.func.attr == "isascii"):
                    g = ast.get_source_segment(src, x.func.value)
                    if g and recv and (g == recv or recv.startswith(g + "[") or recv.startswith(g + ".")):
                        ok = True
                if isinstance(x, ast.Compare) and ast.get_source_segment(src, x.left) == recv:
                    for op, comp in zip(x.ops, x.comparators):
                        if isinstance(op, ast.In) and isinstance(comp, ast.Constant) and isinstance(comp.value, str) and comp.value and set(comp.value) <= set("0123456789"):
                            ok = True
                if (isinstance(x, ast.Call) and isinstance(x.func, ast.Name) and x.func.id == "str"
                        and x.args and isinstance(x.args[0], ast.Call)
                        and isinstance(x.args[0].func, ast.Name) and x.args[0].func.id == "int"
                        and x.args[0].args and ast.get_source_segment(src, x.args[0].args[0]) == recv):
                    ok = True
            if isinstance(cur, (ast.If, ast.While, ast.Assert, ast.Return, ast.Assign, ast.AnnAssign, ast.Expr)):
                break
        if not ok:
            ctx = "\n".join(src.splitlines()[max(0, node.lineno - 4):node.lineno])
            if "bytes.isdigit" not in ctx:
                out.append(node)
    return out

def strict_isdigit(value):
    return value.isascii() and value.isdigit()

class StrictIsdigitTest(unittest.TestCase):
    def test_no_unguarded_isdigit_remains(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(unguarded_isdigit(ast.parse(src), src), [])

    def test_positive_controls_ascii_digits(self):
        self.assertTrue(strict_isdigit("0"))
        self.assertTrue(strict_isdigit("1234567890"))
        self.assertFalse(strict_isdigit(""))
        self.assertFalse(strict_isdigit("12a"))
        self.assertFalse(strict_isdigit("-12"))
        self.assertFalse(strict_isdigit(" 12"))

    def test_non_ascii_digits_rejected(self):
        # Arabic-Indic digits: isdigit() and int() both accept them.
        self.assertTrue("\u0661\u0662".isdigit())
        self.assertEqual(int("\u0661\u0662"), 12)
        self.assertFalse(strict_isdigit("\u0661\u0662"))
        # Superscript two: isdigit() accepts it, int() raises.
        self.assertTrue("\u00b2".isdigit())
        with self.assertRaises(ValueError):
            int("\u00b2")
        self.assertFalse(strict_isdigit("\u00b2"))
        self.assertFalse(strict_isdigit("1\u0662"))

if __name__ == "__main__":
    unittest.main()
