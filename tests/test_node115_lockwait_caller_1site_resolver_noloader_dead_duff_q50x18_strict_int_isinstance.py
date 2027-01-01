import ast, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'
def strict_int(v):
    return isinstance(v, int) and not isinstance(v, bool)
class StrictIntIsinstanceTest(unittest.TestCase):
    def test_every_int_isinstance_rejects_bool(self):
        src = TOOL.read_text(encoding="utf-8")
        tree = ast.parse(src)
        parent = {}
        for n in ast.walk(tree):
            for ch in ast.iter_child_nodes(n):
                parent[ch] = n
        sites = []
        for n in ast.walk(tree):
            if (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                    and n.func.id == 'isinstance' and len(n.args) == 2
                    and ((isinstance(n.args[1], ast.Name) and n.args[1].id == 'int')
                         or (isinstance(n.args[1], ast.Tuple)
                             and any(isinstance(e, ast.Name) and e.id == 'int'
                                     for e in n.args[1].elts)))):
                sites.append(n)
        self.assertTrue(sites)
        for n in sites:
            xseg = ast.get_source_segment(src, n.args[0])
            par = parent.get(n)
            self.assertIsInstance(par, ast.BoolOp,
                'bare isinstance(x, int) accepts True/False: bool subclasses int')
            self.assertTrue(any(
                isinstance(v, ast.UnaryOp) and isinstance(v.op, ast.Not)
                and isinstance(v.operand, ast.Call)
                and isinstance(v.operand.func, ast.Name)
                and v.operand.func.id == 'isinstance'
                and len(v.operand.args) == 2
                and isinstance(v.operand.args[1], ast.Name)
                and v.operand.args[1].id == 'bool'
                and ast.get_source_segment(src, v.operand.args[0]) == xseg
                for v in par.values),
                'int isinstance without a not-bool guard on the same value')
    def test_bool_is_not_an_integer_positive_control(self):
        # The defect: bool subclasses int, so the bare check accepts flags.
        self.assertTrue(isinstance(True, int))
        self.assertTrue(isinstance(False, int))
        self.assertFalse(strict_int(True))
        self.assertFalse(strict_int(False))
        for v in (0, 1, -1, 2 ** 64):
            self.assertTrue(strict_int(v))
        for v in (1.0, '1', None, b'1'):
            self.assertFalse(strict_int(v))
if __name__ == '__main__': unittest.main()
