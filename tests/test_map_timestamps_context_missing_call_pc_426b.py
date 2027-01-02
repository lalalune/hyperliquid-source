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
m=grab('research/work-items/RE-001-node115-foundation-map-timestamps/verify.py',('context',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.SITES={}; m.RANGES={}; m.CALLS=[(0x1000,0x1010,0x1020,0x2000)]; m.CASES={0x2000:(0x3000,)}
m.target=lambda im,p:b''
class I:
 def __init__(self,a,b): self.address=a; self.bytes=b
class FakeCs:
 ins=[]
 def __init__(self,*a): pass
 def disasm(self,data,addr): return list(FakeCs.ins)
class Cap:
 __version__='x'; Cs=FakeCs; CS_ARCH_X86=1; CS_MODE_64=2
m.capstone=Cap
class Im:
 def relative(self): return {0x64e0fc0:0x162a290,0x64e0fd0:0x63f0210}
 def exact_fde(self,a): return (a,a+0x100)
class T(unittest.TestCase):
 def test_bug(self):
  FakeCs.ins=[]
  with self.assertRaisesRegex(ValueError,'call site'):
   m.context(Im())
 def test_ok(self):
  FakeCs.ins=[I(0x1010,b'\xe8'+struct.pack('<i',0x3000-0x1010-5)),I(0x1020,b'\xe8'+struct.pack('<i',0x2000-0x1020-5))]
  self.assertEqual(m.context(Im())['traces'],{})
