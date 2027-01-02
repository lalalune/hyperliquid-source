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
m=grab('research/work-items/RE-004-i3908-late25-timed-price-proof/verify.py',('route',))
m.table=0
def ins(mnemonic,size,ops):
 return types.SimpleNamespace(mnemonic=mnemonic,size=size,address=0,operands=ops)
class T(unittest.TestCase):
 def test_bug(self):
  m.ins={0x2f0569b:ins('jg',2,[types.SimpleNamespace(imm=0x2f05758)])}
  with self.assertRaisesRegex(AssertionError,'cmp before conditional jump'):
   m.route(1,bytes(16))
 def test_ok(self):
  m.ins={0x2f0569b:ins('cmp',3,[types.SimpleNamespace(),types.SimpleNamespace(imm=5)]),0x2f0569e:ins('jg',2,[types.SimpleNamespace(imm=0x2f05758)])}
  self.assertEqual(m.route(10,bytes(16))[0],0x2f05758)
