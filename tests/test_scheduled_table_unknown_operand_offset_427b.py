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
m=grab('research/work-items/RE-001-node115-foundation-scheduled/verify.py',('table',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.BOXES={};m.SHIM=1;m.ONCE=2;m.DROP=3;m.OBS=4
m.read=lambda im,dest,n:struct.pack('<QQQQ',0,168,8,0)[:n]
class O:
 data={'.rodata':struct.pack('<QQQQ',0,168,8,0)}
 def operands(self,sec): return [(99,1,0,('n','.text',0))]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'table slot'):
   m.table(None,O(),'.rodata',0x64014a8,2,{})
 def test_ok(self):
  class E(O):
   def operands(self,sec): return []
  with self.assertRaisesRegex(ValueError,'missing method'):
   m.table(None,E(),'.rodata',0x64014a8,2,{})
