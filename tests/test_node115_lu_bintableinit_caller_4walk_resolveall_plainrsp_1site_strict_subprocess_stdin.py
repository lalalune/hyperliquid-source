import ast
import os
import subprocess
import sys
import unittest
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py'
FUNCS = {"run", "check_output", "check_call", "call", "Popen"}


class StrictSubprocessStdinTest(unittest.TestCase):
    def test_no_bare_subprocess_site(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        sites = 0
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in FUNCS
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"
            ):
                sites += 1
                kw = [k.arg for k in node.keywords]
                self.assertTrue(
                    "stdin" in kw or "input" in kw,
                    "bare subprocess site at line %s" % node.lineno,
                )
        self.assertGreaterEqual(sites, 1)

    def test_output_identical_with_empty_stdin(self):
        argv = [sys.executable, "-c", "print('packet-ok')"]
        self.assertEqual(
            subprocess.check_output(argv, text=True, stdin=subprocess.DEVNULL),
            subprocess.check_output(argv, text=True),
        )

    def test_child_cannot_consume_caller_stdin(self):
        # Counterexample: the old bare call inherits the caller's stdin,
        # so the external tool can consume input meant for the caller
        # (or block waiting on a terminal/pipe). With DEVNULL it sees EOF.
        child = "import sys; sys.stdout.write(sys.stdin.read())"
        for extra, expected in (("", "caller-payload"), (", stdin=subprocess.DEVNULL", "")):
            middle = (
                "import subprocess, sys;"
                "sys.stdout.write(subprocess.check_output("
                "[sys.executable, '-c', %r], text=True%s))" % (child, extra)
            )
            read_fd, write_fd = os.pipe()
            try:
                os.write(write_fd, b"caller-payload")
                os.close(write_fd)
                write_fd = None
                out = subprocess.check_output(
                    [sys.executable, "-c", middle], text=True, stdin=read_fd,
                    timeout=30,
                )
            finally:
                os.close(read_fd)
                if write_fd is not None:
                    os.close(write_fd)
            self.assertEqual(out, expected)


if __name__ == "__main__":
    unittest.main()
