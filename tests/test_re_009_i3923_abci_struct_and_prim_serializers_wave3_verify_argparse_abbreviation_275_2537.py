"""re-009-i3923-abci-struct-and-prim-serializers-wave3-verify-argparse-abbreviation: inexact/unknown argument must refuse, not run."""
import argparse, ast, sys, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-abci-struct-and-prim-serializers-wave3/verify.py'
def _parser_statements():
    tree = ast.parse(TARGET.read_text(encoding="utf-8"))
    picked = []
    def visit(node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.If, ast.With, ast.Try)):
                visit(child)
            elif isinstance(child, ast.stmt):
                src = ast.dump(child)
                if "ArgumentParser" in src or "add_argument" in src or "parse_args" in src or "add_mutually_exclusive_group" in src or "add_argument_group" in src:
                    picked.append(child)
                    if "parse_args" in src:
                        raise StopIteration
                visit(child)
    try:
        visit(tree)
    except StopIteration:
        pass
    return picked
class RegressionTests(unittest.TestCase):
    def test_inexact_argv_rejected(self):
        argv = sys.argv
        sys.argv = ['verify.py', '--gen']
        try:
            with self.assertRaises(SystemExit) as ctx:
                exec(compile(ast.Module(body=_parser_statements(), type_ignores=[]), "<parser>", "exec"),
                     {"argparse": argparse, "Path": Path, "sys": sys, "__doc__": "test", "__name__": "__main__", "HERE": TARGET.parent, "here": TARGET.parent, "COMPILER": Path("compiler"), "argv": sys.argv[1:], "args": sys.argv[1:]})
            self.assertEqual(ctx.exception.code, 2)
        finally:
            sys.argv = argv
if __name__ == "__main__":
    unittest.main()
