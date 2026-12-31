"""Guard the strict-print-flush fix for research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/paired-placement/replay.py."""
import ast
from pathlib import Path
import subprocess
import sys
import unittest

TARGET = Path(__file__).resolve().parents[1] / "research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/paired-placement/replay.py"


class StrictPrintFlushTest(unittest.TestCase):
    def test_no_bare_print_sites(self):
        tree = ast.parse(TARGET.read_text())
        bare = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print":
                flushed = any(
                    kw.arg == "flush" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
                if not flushed:
                    bare.append(node.lineno)
        self.assertEqual(bare, [])

    def test_flushed_line_survives_abrupt_exit_through_pipe(self):
        code = "import os; print('strict-print-flush-probe', flush=True); os._exit(0)"
        out = subprocess.check_output([sys.executable, "-c", code], text=True)
        self.assertEqual(out, "strict-print-flush-probe\n")

    def test_bare_line_is_lost_on_abrupt_exit_through_pipe(self):
        code = "import os; print('strict-print-flush-probe'); os._exit(0)"
        out = subprocess.check_output([sys.executable, "-c", code], text=True)
        self.assertEqual(out, "")

    def test_output_bytes_unchanged_on_normal_exit(self):
        flushed = subprocess.check_output(
            [sys.executable, "-c", "print('a', 'b', sep='-', end='!\\n', flush=True)"], text=True)
        bare = subprocess.check_output(
            [sys.executable, "-c", "print('a', 'b', sep='-', end='!\\n')"], text=True)
        self.assertEqual(flushed, bare)
        self.assertEqual(flushed, "a-b!\n")


if __name__ == "__main__":
    unittest.main()
