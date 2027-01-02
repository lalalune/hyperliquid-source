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
m=grab('research/work-items/RE-001-node115-part-foundation-25-proof/verify.py',('lanes',))
m.cs=type('C',(),{'CS_OP_MEM':3})()
class Op:
 def __init__(s,t,reg=1):
  s.type=t; s.reg=reg; s.size=16; s.mem=type('M',(),{'base':0,'disp':0})()
class I:
 address=0x2000; mnemonic='movups'; operands=[Op(1),Op(3)]
 reg_name=lambda s,r: 'rsi'
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(AssertionError,'address mismatch'):
   m.lanes({0x1000:I()},0x1000,0x1010,{'rsi':0})
 def test_ok(self):
  self.assertEqual(m.lanes({},0x1000,0x1010,{}),[])
