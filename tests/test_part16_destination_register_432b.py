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
m=grab('research/work-items/RE-001-node115-part-foundation-16-proof/verify.py',('destination', 'need'))
m.X86_OP_IMM=2; m.X86_OP_MEM=3; m.X86_REG_RIP=99
class Op:
 def __init__(s,t,imm=0):
  s.type=t; s.imm=imm; s.mem=type('M',(),{'base':99,'disp':4})()
class I:
 def __init__(s,op):
  s.operands=[op]; s.address=0x1000; s.size=5
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'expected RIP'):
   m.destination(I(Op(1)))
 def test_ok(self):
  self.assertEqual(m.destination(I(Op(2,0x2000))),0x2000)
  self.assertEqual(m.destination(I(Op(3))),0x1009)
