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
m=grab('research/work-items/RE-004-genesis-existing-115/verify.py',('check_operands',))
class Ins:
 address=0x1000; size=4; mnemonic='call'; bytes=b'\xe8\x00\x00\x00'; imm_size=4
 operands=[types.SimpleNamespace(imm=0x2000)]
class Eng:
 def disasm(self,body,va): return [Ins()]
m.capstone=types.SimpleNamespace(Cs=lambda a,b: Eng(),CS_ARCH_X86=1,CS_MODE_64=2,x86=types.SimpleNamespace(X86_REG_RIP=41))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(AssertionError,'field end'):
   m.check_operands(0x1000,bytes(4),[(100,4,None,0,0)])
 def test_ok(self):
  m.check_operands(0x1000,bytes(4),[(0,4,None,0x2000,-4)])
