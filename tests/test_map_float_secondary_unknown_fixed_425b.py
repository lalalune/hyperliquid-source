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
m=grab('research/work-items/RE-001-node115-foundation-map-float/verify.py',('secondary',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.op=lambda name:'Vec::from_iter'
m.shared={'FIXED':{}}
m.bucket={'code_symbol':lambda b,label,sec:label}
_state={'label':'mystery'}
class _B:
 def operands(self,sec): return [(0,9,-4,(_state['label'],'.text',0))]
class _Im:
 def relative(self): return {0x1004:0x141e264}
def _run(label):
 _state['label']=label
 return m.secondary(_Im(),{'fn':(_B(),'.text.fn',0)},0x1000,'fn',bytes(8))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'allocation binding symbol'):
   _run('mystery')
 def test_ok(self):
  edges=_run('x12handle_error')
  self.assertEqual(edges[0]['resolved'],0x141e264)
