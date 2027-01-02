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
m=grab('research/work-items/RE-004-node115-part-assets-02-proof/verify.py',('graph',))
class Op:
 type=2; imm=0x9999
class Ins:
 def __init__(self,mn,ops=()): self.mnemonic=mn; self.operands=list(ops); self.size=2
 def group(self,g): return self.mnemonic=='jmp'
m.cs=types.SimpleNamespace(CS_GRP_JUMP=1,x86=types.SimpleNamespace(X86_OP_IMM=2))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.graph({0x1000:Ins('jmp',[Op()])})
 def test_ok(self):
  m.graph({0x1000:Ins('ret')})
