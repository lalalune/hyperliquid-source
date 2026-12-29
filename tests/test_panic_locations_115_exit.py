"""panic_locations_115 must exit nonzero when a first-party panic
Location has no harness code: a verdict that is only printed passes
every caller that reads the exit status.

tools/panic_locations_115.py runs the audit at import time, so the
test extracts audit_exit by AST, as other script-tool tests do, and
checks the script wires its total into sys.exit.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "tools" / "panic_locations_115.py").read_text()


def load_audit_exit():
    fn = next(n for n in ast.parse(SRC).body
              if isinstance(n, ast.FunctionDef) and n.name == "audit_exit")
    ns = {}
    exec(compile(ast.Module([fn], []), "panic_locations_115.py", "exec"), ns)
    return ns["audit_exit"]


class AuditExitTests(unittest.TestCase):
    def test_missing_location_fails_and_clean_audit_passes(self):
        audit_exit = load_audit_exit()
        self.assertEqual(audit_exit(0), 0)
        self.assertEqual(audit_exit(1), 1)
        self.assertEqual(audit_exit(7), 1)

    def test_script_exits_with_the_accumulated_total(self):
        self.assertIn("total_bad += bad", SRC)
        self.assertIn("sys.exit(audit_exit(total_bad))", SRC)


if __name__ == "__main__":
    unittest.main()
