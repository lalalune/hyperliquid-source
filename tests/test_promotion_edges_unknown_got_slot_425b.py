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
m=grab('research/work-items/RE-001-node115-foundation-map-promotion/verify.py',('promotion_edges',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.bucket={'code_symbol':lambda b,label,sec:label,'plt_import':lambda im,dest:''}
m.shared={'FIXED':{'18handle_alloc_error':0x5000}}
_state={'rel':{}}
class _B:
 def operands(self,sec): return [(0,9,-4,('x18handle_alloc_error','.text',0))]
class _Im:
 def relative(self): return _state['rel']
def _run(rel):
 _state['rel']=rel
 return m.promotion_edges(_Im(),{'fn':(_B(),'.text',0)},0x1000,'fn',struct.pack('<i',0xffc)+bytes(4))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'unknown GOT slot'):
   _run({})
 def test_ok(self):
  edges=_run({0x2000:0x5000})
  self.assertEqual(edges[0]['resolved'],0x5000)
  self.assertEqual(edges[0]['symbol'],'x18handle_alloc_error')
