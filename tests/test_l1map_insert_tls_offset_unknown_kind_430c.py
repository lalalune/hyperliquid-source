import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-l1map-insert-rows/verify.py',"tls_offset")
class T(unittest.TestCase):
 def test_bug(self):
  r={'offset':0,'kind':99,'relaxation':'tlsgd-gd-le','tls_offset':7}
  with self.assertRaises(ValueError): m.tls_offset(None,0x1000,b"\x00"*16,r,{})
 def test_ok(self):
  r={'offset':0,'kind':23,'tls_offset':7}
  self.assertEqual(m.tls_offset(None,0x1000,b"\x00"*16,r,{}),7)
