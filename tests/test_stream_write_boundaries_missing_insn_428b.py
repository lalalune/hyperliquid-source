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
m=grab('research/work-items/RE-001-node115-foundation-stream-write/verify.py',('boundaries',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
import types
ROWS=[]
class D:
 def disasm_lite(self,body,a): return list(ROWS)
m.capstone=types.SimpleNamespace(Cs=lambda *a:D(),CS_ARCH_X86=1,CS_MODE_64=2)
m.WRITE=0x14c37f0
m.read=lambda im,a,n:b'x'*n
class Im:
 def exact_fde(self,a): return a,a+16
CHECKS=[(0x14c3819,'cmp','r15, rax'),(0x14c381c,'jae','0x14c3879'),(0x1533d81,'cmp','rdx, rcx'),(0x1533d84,'jbe','0x1533d9a'),(0x1533d9a,'cmp','r14, rax'),(0x1533d9d,'jae','0x1533dc4'),(0x14c388b,'je','0x14c3838'),(0x14c3899,'jmp','0x14c3838')]
class T(unittest.TestCase):
 def test_bug(self):
  ROWS[:]=[(pc,3,op,arg) for pc,op,arg in CHECKS[:1]]
  with self.assertRaisesRegex(ValueError,'boundary insns'):
   m.boundaries(Im())
 def test_ok(self):
  ROWS[:]=[(pc,3,op,arg) for pc,op,arg in CHECKS]
  self.assertEqual(len(m.boundaries(Im())),8)
