import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-abi-token-3918580/census.py',"call")
class Img:
 def extent(self,s,n): pass
 def read(self,s,n): return b"\xe8"+struct.pack("<i",0x2000-s-5)
class Fr:
 @staticmethod
 def decode(code,start): return None,{0:(0,"call",0x2000)}
m.frames=Fr; m.digest=lambda b:"d"
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"call end not after start"): m.call(Img(),0x1000,0x900,0x2000)
 def test_ok(self):
  self.assertEqual(m.call(Img(),0x1000,0x1005,0x2000)["site"],0x1000)
