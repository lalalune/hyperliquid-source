import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-l1map-from-vec/verify.py',"decode")
m.require=lambda ok,why: (_ for _ in ()).throw(ValueError(why)) if not ok else None
class T(unittest.TestCase):
 def test_bug(self):
  img=types.SimpleNamespace(relative={})
  with self.assertRaises(ValueError): m.decode(img,0x1000,b"\x00"*16,[(-4,2,"sym",-4)])
 def test_ok(self):
  img=types.SimpleNamespace(relative={})
  rows=m.decode(img,0x1000,b"\x00"*16,[(0,2,"sym",-4)])
  self.assertEqual(rows[0]["destination"],hex(0x1004))
