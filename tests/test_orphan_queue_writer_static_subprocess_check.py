"""Subprocess-check tests for orphan-queue-writer-static.

subprocess.run(...).stdout without check=True parses a failed
command's empty/partial stdout as if it were complete output.
These tests pin the hardened behaviour: every .stdout/.stderr
-direct subprocess.run/call site names check=True, a failing
command raises CalledProcessError, and a successful command's
stdout is unchanged (positive control).
"""
import ast
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "orphan_queue_writer_static.py"


def unchecked_stdout_sites(tree):
    parent = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if not (isinstance(f, ast.Attribute)
                and f.attr in ("run", "call")
                and isinstance(f.value, ast.Name)
                and f.value.id in ("subprocess", "sp")):
            continue
        par = parent.get(node)
        if not (isinstance(par, ast.Attribute)
                and par.attr in ("stdout", "stderr")):
            continue
        kws = {k.arg: k.value for k in node.keywords if k.arg}
        check = kws.get("check")
        if not (isinstance(check, ast.Constant)
                and check.value is True):
            bad.append((node.lineno, f.attr))
    return bad


class SubprocessCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(TOOL.read_text(encoding="utf-8"))

    def test_no_unchecked_stdout_sites_remain(self):
        self.assertEqual(unchecked_stdout_sites(self.tree), [])

    def test_failing_command_raises(self):
        code = "print('partial');raise SystemExit(3)"
        with self.assertRaises(subprocess.CalledProcessError):
            subprocess.run([sys.executable, "-c", code],
                           capture_output=True, text=True,
                           check=True).stdout

    def test_success_stdout_unchanged(self):
        out = subprocess.run(
            [sys.executable, "-c", "print('ok')"],
            capture_output=True, text=True, check=True).stdout
        self.assertEqual(out, "ok\n")


if __name__ == "__main__":
    unittest.main()
