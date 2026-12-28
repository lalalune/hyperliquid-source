"""Tests for strict-subprocess-stdout in research/work-items/RE-012-node115-node-runtime-blocking-output-drop-wave28/verify.py.

subprocess.run([...], capture_output=True, text=True).stdout without
check=True silently yields empty/partial stdout when the external
tool (objdump/readelf/git) fails -- missing binary, bad address
range, unreadable target -- and the parser downstream then reports
"no frames / no relocations / no entries" instead of the tool
failure. The tool now passes check=True at every such site, so a
failed command raises CalledProcessError. Source is checked by AST
so module-level setup is not executed; behaviour controls run the
same checked/unchecked forms against the Python interpreter.
"""
import ast
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'research/work-items/RE-012-node115-node-runtime-blocking-output-drop-wave28/verify.py'

def unchecked_stdout_sites(tree):
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            child._parent = node
    out = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "run"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in ("subprocess", "sp")):
            continue
        if any(k.arg == "check" for k in node.keywords):
            continue
        par = getattr(node, "_parent", None)
        if isinstance(par, ast.Attribute) and par.attr == "stdout":
            out.append(node)
    return out

class StrictSubprocessStdoutTest(unittest.TestCase):
    def test_no_unchecked_stdout_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        self.assertEqual(unchecked_stdout_sites(tree), [])

    def test_positive_control_success_stdout_unchanged(self):
        out = subprocess.run([sys.executable, "-c", "print('ok')"],
                             capture_output=True, text=True, check=True).stdout
        self.assertEqual(out, "ok\n")

    def test_failed_command_raises_not_empty_stdout(self):
        argv = [sys.executable, "-c", "import sys; sys.exit(3)"]
        # The old form silently returns empty stdout on failure.
        self.assertEqual(subprocess.run(argv, capture_output=True, text=True).stdout, "")
        with self.assertRaises(subprocess.CalledProcessError):
            subprocess.run(argv, capture_output=True, text=True, check=True).stdout

if __name__ == "__main__":
    unittest.main()
