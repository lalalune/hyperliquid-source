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
m=grab('research/work-items/RE-001-node115-part-foundation-12-proof/verify.py',('trace',))
class Rig:
 def __init__(s,image,patches=None):
  s.pointers={0x64e2320:0}; s.slots={}; s.seen={0x1771af8,0x1771b97,0x1771bad,0x1771bb2,0x1771b06}
  s.memory=type('M',(),{'statics':{9:19}})()
class E:
 Rig=Rig; UNINIT=-9; FD=9
 need=staticmethod(lambda ok,*w: (_ for _ in ()).throw(ValueError(w)) if not ok else None)
 run_case=staticmethod(lambda rig,case: (rig.pointers_seen.append(0),[0]*5+['0',0,0,0,'poll({fd=7,events=1,revents=0},1,-1) '*3+'close(7)'])[1])
_unused=staticmethod(lambda rig,case: [0]*5+['0',0,0,0,'poll({fd=7,events=1,revents=0},1,-1) '*3+'close(7)'])
m.e=E; m.poll=lambda rig: None
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(AssertionError,'unsupported terminal'):
   m.trace(None,5)
 def test_ok(self):
  self.assertTrue(m.trace(None,0).startswith('TRACE 0 '))
