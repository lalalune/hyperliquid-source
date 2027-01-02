import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-l1map-demote-collect-ssov2/verify.py',"compare")
class T(unittest.TestCase):
 def img(self): return types.SimpleNamespace(blob=b"\x90"*64,offset=lambda va:0)
 def test_bug(self):
  with self.assertRaises(ValueError): m.compare(self.img(),0x1000,b"\x90"*16,[{'offset':100}])
 def test_ok(self):
  t,diff,raw=m.compare(self.img(),0x1000,b"\x90"*16,[{'offset':4}])
  self.assertEqual(diff,[])
