"""same_data must report an unrelocated/symbol/cyclic operand target as
AssertionError (the per-window OPERAND MISMATCH operand_audit records),
not crash the whole audit with TypeError/RecursionError.

tools/operand_audit_115.py runs the audit at import time, so the test
extracts same_data by AST, as other script-tool tests do.
"""
import ast
import re
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_same_data():
    src = (ROOT / "tools" / "operand_audit_115.py").read_text()
    fn = next(n for n in ast.parse(src).body
              if isinstance(n, ast.FunctionDef) and n.name == "same_data")
    ns = {"re": re, "struct": struct,
          "PATH": re.compile(rb"[A-Za-z0-9_./-]+[.]rs"), "PATHS": []}
    exec(compile(ast.Module([fn], []), "operand_audit_115.py", "exec"), ns)
    return ns["same_data"]


same_data = load_same_data()


class Target:
    """T.rel maps a relocated slot to its addend (int) for RELATIVE
    relocations and to ("sym", index) for symbol relocations, exactly
    as build.Target builds it; unrelocated slots are absent."""

    def __init__(self, rel, data=None):
        self.rel = rel
        self.data = data or {}

    def at(self, va, n):
        return self.data.get(va, b"\x00" * n)[:n]


class Obj:
    """One 8-byte slot in section 1 relocated to a symbol in section 2."""

    def __init__(self, cyclic=False):
        self.names = ["", ".data.rel.ro", ".rodata.str"]
        self.H = {1: [0] * 10, 2: [0] * 10}
        self.H[2][2] = 0x30  # SHF_MERGE | SHF_STRINGS
        self.H[2][9] = 1
        self.syms = [("msg", 0, 2, 0, 0)]
        self.rel = {1: [(0, 1, 0, 0)]}
        if cyclic:
            self.names[2] = ".data.rel.ro"
            self.H[2][2] = 0
            self.syms = [("node", 0, 2, 0, 0)]
            self.rel = {1: [(0, 1, 0, 0)], 2: [(0, 1, 0, 0)]}

    def data(self, shn):
        return b"\x00" * 8 if shn == 1 else b"hello\x00"


class SameDataTargetTests(unittest.TestCase):
    def test_unrelocated_target_slot_is_mismatch_not_crash(self):
        with self.assertRaises(AssertionError):
            same_data(Target({}), Obj(), 1, 0, 0x1000)

    def test_symbol_relocated_target_slot_is_mismatch_not_crash(self):
        with self.assertRaises(AssertionError):
            same_data(Target({0x1000: ("sym", 7)}), Obj(), 1, 0, 0x1000)

    def test_cyclic_pointer_table_is_mismatch_not_recursion_error(self):
        target = Target({0x1000: 0x2000, 0x2000: 0x2000})
        with self.assertRaises(AssertionError):
            same_data(target, Obj(cyclic=True), 1, 0, 0x1000)

    def test_unterminated_string_operand_is_mismatch_not_crash(self):
        # SHF_STRINGS section whose bytes from the operand offset
        # hold no NUL: malformed operand content, reported as the
        # per-window mismatch, not a ValueError crashing the audit.
        class Unterminated(Obj):
            def data(self, shn):
                return b"hello"
        with self.assertRaises(AssertionError):
            same_data(Target({}), Unterminated(), 2, 0, 0x2000)

    def test_relocated_string_still_compares_equal(self):
        target = Target({0x1000: 0x2000}, {0x2000: b"hello\x00"})
        self.assertEqual(same_data(target, Obj(), 1, 0, 0x1000),
                         [{"bytes": 6}])


def load_audit_exit():
    src = (ROOT / "tools" / "operand_audit_115.py").read_text()
    fn = next(n for n in ast.parse(src).body
              if isinstance(n, ast.FunctionDef) and n.name == "audit_exit")
    ns = {}
    exec(compile(ast.Module([fn], []), "operand_audit_115.py", "exec"), ns)
    return ns["audit_exit"]


class AuditExitTests(unittest.TestCase):
    """The printed verdict must also be the exit status."""

    def test_mismatch_and_missing_window_fail(self):
        audit_exit = load_audit_exit()
        wins = [{"id": "a"}, {"id": "b"}]
        self.assertEqual(audit_exit(wins, {"a": ("ok", "f", 1),
                                           "b": ("ok", "g", 2)}), 0)
        self.assertEqual(audit_exit(
            wins, {"a": ("ok", "f", 1),
                   "b": ("OPERAND MISMATCH", "g", "data differs")}), 1)
        # No compiled function found for b: not a clean audit.
        self.assertEqual(audit_exit(wins, {"a": ("ok", "f", 1)}), 1)


if __name__ == "__main__":
    unittest.main()
