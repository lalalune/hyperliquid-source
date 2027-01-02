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
m=grab('research/work-items/RE-001-node115-part-foundation-17-proof/verify.py',('check_arm',))
class I:
 def __init__(s,a,z=1,mn='nop',ops=()):
  s.address=a; s.size=z; s.mnemonic=mn; s.operands=list(ops); s.bytes=b'\x90'*z; s.op_str=''
class Op:
 imm=0x9999
class J(I):
 def __init__(s,a,mn='jmp'):
  super().__init__(a,2,mn,[Op()])
 group=lambda s,g: True
class MD:
 rows=[]
 disasm=lambda s,d,a: list(MD.rows)
m.md=MD(); m.CS_GRP_JUMP=1
class T(unittest.TestCase):
 def test_bug(self):
  MD.rows=[J(0x16278e2)]
  with self.assertRaisesRegex(AssertionError,'outside ISO arm'):
   m.check_arm(b'\x00'*4)
 def test_ok(self):
  MD.rows=[I(0x16278e2,1,'ret')]
  with self.assertRaisesRegex(ValueError,'unexpected ISO arm calls'):
   m.check_arm(b'\xc3')
