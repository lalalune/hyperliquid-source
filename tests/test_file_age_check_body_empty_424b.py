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
m=grab('research/work-items/RE-001-node115-foundation-file-age/verify.py',('check_body',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.compare=lambda s,t,masks: dict(relocation_qualified=t in (b'',b'abcd'))
class _Obj:
 functions={'f':(b'',[])}
class _Im:
 def __init__(self,end): self.end=end
 def exact_fde(self,start): return (start,self.end)
class T(unittest.TestCase):
 def test_bug(self):
  m.read_at=lambda im,a,n: b''
  with self.assertRaisesRegex(ValueError,'empty body'):
   m.check_body(_Im(0x1000),_Obj(),'f',0x1000)
 def test_ok(self):
  m.read_at=lambda im,a,n: b'abcd'
  src,tgt,masks,metrics=m.check_body(_Im(0x1004),_Obj(),'f',0x1000)
  self.assertEqual(tgt,b'abcd')
