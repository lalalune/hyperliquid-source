import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-l1map-hinted-margin-rows/verify.py',"same_object","library")
m.LIB=[]
class T(unittest.TestCase):
 def test_bug(self):
  a={'kind':'location','file':'src/x.rs','line':1,'column':2}
  self.assertFalse(m.same_object(a,{'kind':'text','text':'hi'}))
 def test_ok(self):
  self.assertTrue(m.same_object({'kind':'text','text':'hi'},{'kind':'text','text':'hi'}))
