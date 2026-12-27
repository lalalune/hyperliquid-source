"""Broken-pipe tests for action-dispatch-callsite-graph-115.

The tool prints JSON to stdout with no BrokenPipeError
handling: piping into a reader that closes early (`| head`)
raised a traceback (exit 1, plus a possible secondary flush
error at shutdown). The __main__ entrypoint now catches
BrokenPipeError, dup2s /dev/null over stdout, and exits 141
(128 + SIGPIPE) with no traceback. These tests extract the
actual handler from the tool and reproduce both behaviours in
subprocesses; the positive control shows normal output and
exit code are unchanged.
"""
import ast
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "action_dispatch_callsite_graph_115.py"
PAYLOAD = {"x": "y" * 200000}
PRINT_LINE = "print(json.dumps(PAYLOAD)); sys.stdout.flush()"


def handler_source():
    src = TOOL.read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.If) and "__main__" in (
                ast.get_source_segment(src, node.test) or ""):
            for sub in ast.walk(node):
                if isinstance(sub, ast.ExceptHandler) and \
                        isinstance(sub.type, ast.Name) and \
                        sub.type.id == "BrokenPipeError":
                    return "\n".join(
                        ast.unparse(stmt) for stmt in sub.body)
    raise AssertionError("no BrokenPipeError handler in entrypoint")


def program(with_handler):
    lines = ["import json, os, sys",
             "PAYLOAD = {'x': 'y' * 200000}"]
    if with_handler:
        lines.append("try:")
        lines.append("    " + PRINT_LINE)
        lines.append("except BrokenPipeError:")
        for ln in handler_source().splitlines():
            lines.append("    " + ln if ln.strip() else ln)
    else:
        lines.append(PRINT_LINE)
    return "\n".join(lines) + "\n"


def run_broken_pipe(code):
    read_fd, write_fd = os.pipe()
    os.close(read_fd)  # reader already gone: first write breaks
    try:
        proc = subprocess.Popen(
            [sys.executable, "-c", code], stdout=write_fd,
            stderr=subprocess.PIPE, text=True)
    finally:
        os.close(write_fd)
    _, stderr = proc.communicate(timeout=60)
    return proc.returncode, stderr


class BrokenPipeTests(unittest.TestCase):
    def test_handler_present_with_devnull_dup2_and_141(self):
        handler = handler_source()
        self.assertIn("os.dup2", handler)
        self.assertIn("os.devnull", handler)
        self.assertIn("SystemExit(141)", handler)

    def test_broken_pipe_exits_141_without_traceback(self):
        code, stderr = run_broken_pipe(program(True))
        self.assertEqual(code, 141)
        self.assertNotIn("Traceback", stderr)
        self.assertNotIn("BrokenPipeError", stderr)

    def test_unhandled_version_tracebacks(self):
        # Pre-fix behaviour, reproduced for contrast.
        code, stderr = run_broken_pipe(program(False))
        self.assertNotEqual(code, 141)
        self.assertIn("BrokenPipeError", stderr)

    def test_normal_output_unchanged_positive_control(self):
        proc = subprocess.run(
            [sys.executable, "-c", program(True)],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout), PAYLOAD)
        self.assertEqual(proc.stderr, "")


if __name__ == "__main__":
    unittest.main()
