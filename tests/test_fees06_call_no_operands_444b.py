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
m=grab('research/work-items/RE-004-node115-part-fees-06-proof/verify.py',('show', 'call'))
class Op:
 type=2; imm=0x1234
class Ins:
 address=0x1000; mnemonic='call'; op_str='0x1234'
 bytes=b'\xe8\x00'
 def __init__(self,ops): self.operands=ops
m.capstone=types.SimpleNamespace(x86=types.SimpleNamespace(X86_OP_IMM=2))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.call({0x1000:Ins([])}, 0x1000)
 def test_ok(self):
  self.assertEqual(m.call({0x1000:Ins([Op()])}, 0x1000), 0x1234)
