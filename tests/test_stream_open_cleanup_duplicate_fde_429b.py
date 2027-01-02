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
m=grab('research/work-items/RE-001-node115-foundation-stream-open/verify.py',('cleanup',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.OPEN=0x1000
m.sections=lambda blob: {}
m.read=lambda im,a,n: bytes(48)
ROWS=[[27,39,284,0],[155,190,289,0],[207,241,246,0],[268,276,278,1],[299,301,336,1],[301,342,None,0]]
m.parse_lsda=lambda blob,secs,fde: [dict(start=0x1000+r[0],end=0x1000+r[1],landing=(0x1000+r[2] if r[2] else None),action=r[3]) for r in ROWS]
class B:
 data={'.gcc_except_table.foo':bytes(48)}
 def operands(self,sec): return []
class Img:
 blob=b''
def run(n):
 m.eh_frame_records=lambda blob,secs: (None,[{'start':0x1000,'lsda':0x172c40}]*n)
 return m.cleanup(Img(),B(),'foo')
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'one exception table'):
   run(2)
 def test_ok(self):
  self.assertEqual(run(1)['address'],0x172c40)
