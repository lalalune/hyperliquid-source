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
m=grab('research/work-items/RE-001-node115-foundation-sequence-cleanup/verify.py',('destination',))
import types
m.capstone=types.SimpleNamespace(x86=types.SimpleNamespace(X86_OP_IMM=1,X86_OP_MEM=2,X86_REG_RIP=3))
class Op:
 def __init__(self,type,imm=0):
  self.type=type;self.imm=imm;self.mem=types.SimpleNamespace(base=3)
class Ins:
 def __init__(self,op): self.operands=[op];self.address=0x1000;self.size=7;self.disp=0x10
class Img:
 rel={}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(AssertionError,'rip slot'):
   m.destination(Img(),Ins(Op(2)))
 def test_ok(self):
  self.assertEqual(m.destination(Img(),Ins(Op(1,0x2000))),0x2000)
