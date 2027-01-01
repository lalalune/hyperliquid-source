"""re-001-gossip-report-reserve-allocation-dispatch-115-collect-argparse-abbreviation: inexact/unknown argument must refuse, not run."""
import argparse, ast, sys, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-gossip-report-reserve-allocation-dispatch-115/collect.py'
def _parser_statements():
    tree = ast.parse(TARGET.read_text(encoding="utf-8"))
    picked = []
    body = []
    for node in tree.body:
        body.extend(node.body if isinstance(node, ast.If) else [node])
    for node in body:
        src = ast.dump(node)
        if "ArgumentParser" in src or "add_argument" in src or "parse_args" in src:
            picked.append(node)
            if "parse_args" in src:
                break
    return picked
class RegressionTests(unittest.TestCase):
    def test_inexact_argv_rejected(self):
        argv = sys.argv
        sys.argv = ['collect.py', '--o', 'out']
        try:
            with self.assertRaises(SystemExit) as ctx:
                exec(compile(ast.Module(body=_parser_statements(), type_ignores=[]), "<parser>", "exec"),
                     {"argparse": argparse, "Path": Path, "sys": sys})
            self.assertEqual(ctx.exception.code, 2)
        finally:
            sys.argv = argv
if __name__ == "__main__":
    unittest.main()
