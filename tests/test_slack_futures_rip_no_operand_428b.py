import ast, csv, hashlib, json, os, re, struct, sys, types, unittest
from pathlib import Path
def grab(src, names):
    p = os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1] / src)
    tree = ast.parse(Path(p).read_text())
    want = set(names)
    nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in want]
    g = dict(struct=struct, json=json, hashlib=hashlib, re=re, csv=csv, Path=Path,
             portable_name=lambda s: s)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), p, "exec"), g)
    ns = type('_NS', (), {})(); ns.__dict__ = g; return ns
m=grab('research/work-items/RE-001-node115-foundation-slack-alert-futures/verify.py',('rip',))
class X:
 def __init__(self,op): self.op_str=op;self.address=0x1000;self.size=7
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'rip operand'):
   m.rip(X('rax, rbx'))
 def test_ok(self):
  self.assertEqual(m.rip(X('rax, [rip + 0x10]')),0x1017)
