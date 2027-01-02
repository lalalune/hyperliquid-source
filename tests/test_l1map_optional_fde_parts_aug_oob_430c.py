import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-l1map-hinted-optional-rows/verify.py',"fde_parts","uleb")
def sec(ln):
 b=bytearray(64); struct.pack_into("<II",b,0,20,4); b[9:12]=b"zR\0"; b[16]=ln; b[17:24]=b"\x01\x02\0\0\0\0\0"; return bytes(b)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(ValueError): m.fde_parts(sec(100),0)
 def test_ok(self):
  prog,a,al,aug=m.fde_parts(sec(0),0); self.assertEqual((prog,aug),(b"\x01\x02","zR"))
