"""Tests for the strict-lower consolidation in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

Built-in str.lower() folds Unicode lookalikes into ASCII (Kelvin
sign to "k"), so a non-ASCII lookalike token would silently match
ASCII names. Every .lower() in this tool now routes through
_lower_strict. Helper loaded by AST extraction so the test does
not execute tool module-level setup.
"""
import ast, pathlib, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
TOOL=ROOT/'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'
def load_helper():
    tree=ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node,ast.FunctionDef) and node.name=="_lower_strict":
            ns={}; exec(compile(ast.Module(body=[node],type_ignores=[]),str(TOOL),"exec"),ns)
            return ns["_lower_strict"]
    raise AssertionError("_lower_strict helper not found in "+str(TOOL))
class LowerStrictTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.lower=staticmethod(load_helper())
    def test_positive_controls_unchanged(self):
        self.assertEqual(self.lower("PTR"),"ptr")
        self.assertEqual(self.lower("Rax_09"),"rax_09")
        self.assertEqual(self.lower(""),"")
    def test_non_ascii_lookalikes_refused(self):
        for bad in ("\u212a","\u0130","\u03a3\u03a3","caf\u00e9","\uff21"):
            with self.assertRaises(ValueError,msg=repr(bad)): self.lower(bad)
    def test_all_sites_wrapped(self):
        self.assertEqual(TOOL.read_text(encoding="utf-8").count("_lower_strict("),2)
if __name__=="__main__": unittest.main()
