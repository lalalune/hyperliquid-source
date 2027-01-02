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
m=grab('research/work-items/RE-001-node115-foundation-stream-release/verify.py',('bind',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.liner={'destination':lambda target,start,pos: 0x5000,'GOT':{}}
m.bucket={'code_symbol':lambda build,label,sec: '_Unwind_Resume','plt_import':lambda im,dest: '_Unwind_Resume'}
m.CALLEES={}
class Build:
 def __init__(self,ops): self._ops=ops
 def operands(self,sec): return self._ops
class T(unittest.TestCase):
 def test_bug(self):
  ops=[(0,4,-4,('a','s',0)),(0,4,-4,('a','s',0))]
  with self.assertRaisesRegex(ValueError,'duplicate operand offset'):
   m.bind(None,{},Build(ops),'foo',0x1000,b'x'*8)
 def test_ok(self):
  got=m.bind(None,{},Build([(0,4,-4,('a','s',0))]),'foo',0x1000,b'x'*8)
  self.assertEqual(len(got),1)
