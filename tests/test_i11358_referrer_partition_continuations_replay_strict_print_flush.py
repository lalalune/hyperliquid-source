import ast
import os
import subprocess
import sys
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-partition-continuations/replay.py'


class StrictPrintFlushTest(unittest.TestCase):
    def test_no_bare_print_site(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        sites = 0
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "print"
            ):
                sites += 1
                kw = [k.arg for k in node.keywords]
                self.assertIn(
                    "flush", kw,
                    "bare print site at line %s" % node.lineno,
                )
        self.assertGreaterEqual(sites, 1)

    def test_output_identical_on_normal_exit(self):
        # Positive control: flushing changes timing, never the bytes.
        for extra in ("", ", flush=True"):
            out = subprocess.check_output(
                [sys.executable, "-c", "print('packet-ok'%s)" % extra],
                text=True, stdin=subprocess.DEVNULL, timeout=30,
            )
            self.assertEqual(out, "packet-ok\n")

    def test_buffered_output_lost_on_abrupt_exit(self):
        # Counterexample: stdout to a pipe is fully buffered, so a bare
        # print sits in the buffer; an abrupt exit (kill/crash, modelled
        # deterministically with os._exit) loses it entirely, while the
        # flushed form has already reached the pipe.
        for extra, expected in (("", ""), (", flush=True", "packet-ok\n")):
            code = "import os; print('packet-ok'%s); os._exit(0)" % extra
            out = subprocess.check_output(
                [sys.executable, "-c", code],
                text=True, stdin=subprocess.DEVNULL, timeout=30,
            )
            self.assertEqual(out, expected)


if __name__ == "__main__":
    unittest.main()
