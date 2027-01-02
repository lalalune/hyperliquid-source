import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-l1map-ip-map-readers/verify.py',"Obj")
class T(unittest.TestCase):
 def obj(self):
  o=m.Obj.__new__(m.Obj); o.rel={0:[(0,2,0,('f',2,3,0x1000,0))]}; return o
 def test_bug(self):
  self.assertIsNone(self.obj().table(0,0,6,3,0x1000))
 def test_ok(self):
  self.assertEqual(self.obj().table(0,0,4,3,0x1000),[0])
