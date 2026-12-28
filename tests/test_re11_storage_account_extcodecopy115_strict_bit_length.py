"""Strict bit-length tests for re11-storage-account-extcodecopy115.

(expr).bit_length() silently drops the sign of a negative receiver
((-8).bit_length() == 4 == (8).bit_length()), so a corrupted or
underflowed evidence value measures as a plausible small width, and
a bool flag measures as width 0/1. These tests pin the hardened
behaviour: no eligible bare bit_length() call remains outside the
strict_bit_length helper, non-negative values return exactly the
builtin width (positive control), and negative/bool receivers are
refused. The helper is extracted via AST so the tool module
(possible top-level side effects) is never imported. Receivers
provably non-negative by construction (len/abs, x & const, x & -x
lowbit, x % positive const, unsigned int.from_bytes) may remain.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "re11_storage_account_extcodecopy115.py"


def load_helper(tree, source):
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) \
                and node.name == "strict_bit_length":
            ns = {}
            exec(ast.get_source_segment(source, node), ns)
            return ns["strict_bit_length"]
    raise AssertionError("strict_bit_length helper not found")


def _nonneg_const(node):
    return isinstance(node, ast.Constant) \
        and isinstance(node.value, int) \
        and not isinstance(node.value, bool) and node.value >= 0


def _provably_nonneg(node):
    if _nonneg_const(node):
        return True
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id in (
                "len", "abs", "strict_bit_length"):
            return True
        if isinstance(node.func, ast.Name) and node.func.id == "max" \
                and any(_nonneg_const(a) for a in node.args):
            return True
        if isinstance(node.func, ast.Attribute):
            if node.func.attr in ("bit_length", "count", "index"):
                return True
            if node.func.attr == "from_bytes" \
                    and isinstance(node.func.value, ast.Name) \
                    and node.func.value.id == "int":
                return not any(
                    k.arg == "signed"
                    and isinstance(k.value, ast.Constant)
                    and k.value.value is True
                    for k in node.keywords)
        return False
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.BitAnd):
            if _nonneg_const(node.left) or _nonneg_const(node.right):
                return True
            for a, b in ((node.left, node.right),
                         (node.right, node.left)):
                if isinstance(b, ast.UnaryOp) \
                        and isinstance(b.op, ast.USub) \
                        and ast.dump(a) == ast.dump(b.operand):
                    return True
            return False
        if isinstance(node.op, ast.Mod):
            return isinstance(node.right, ast.Constant) \
                and isinstance(node.right.value, int) \
                and node.right.value > 0
        return False
    if isinstance(node, ast.IfExp):
        return _provably_nonneg(node.body) \
            and _provably_nonneg(node.orelse)
    return False


def bare_sites(tree):
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if not isinstance(node.func, ast.Attribute) \
                or node.func.attr != "bit_length":
            continue
        if node.args or node.keywords:
            continue
        # the helper's own value.bit_length() is the implementation
        if isinstance(node.func.value, ast.Name) \
                and node.func.value.id == "value":
            continue
        if _provably_nonneg(node.func.value):
            continue
        bad.append(node.lineno)
    return bad


class StrictBitLengthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = TOOL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)
        cls.strict_bit_length = staticmethod(
            load_helper(cls.tree, cls.source))

    def test_no_bare_eligible_bit_length_calls_remain(self):
        self.assertEqual(bare_sites(self.tree), [])

    def test_nonnegative_matches_builtin(self):
        for value in (0, 1, 2, 3, 7, 8, 255, 256, 2 ** 64 - 1,
                      2 ** 255):
            self.assertEqual(self.strict_bit_length(value),
                             value.bit_length())

    def test_negative_receiver_is_refused(self):
        # The builtin silently drops the sign:
        self.assertEqual((-1).bit_length(), 1)
        self.assertEqual((-8).bit_length(), (8).bit_length())
        for value in (-1, -2, -8, -(2 ** 64)):
            with self.assertRaises(ValueError):
                self.strict_bit_length(value)

    def test_bool_receiver_is_refused(self):
        self.assertEqual(True.bit_length(), 1)
        with self.assertRaises(TypeError):
            self.strict_bit_length(True)
        with self.assertRaises(TypeError):
            self.strict_bit_length(False)


if __name__ == "__main__":
    unittest.main()
