import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-agent-vote-57d5580/census.py',"frame")
m.require=lambda c,msg: (_ for _ in ()).throw(AssertionError(msg)) if not c else None
class E:
 index={0x1000:{"end":0x1010,"lsda":None,"cie":0x2000,"fde":0x3000}}
 def read(self,addr,n):
  if n==4: return struct.pack("<I",8)
  return bytes(6)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"truncated frame record"): m.frame(E(),0x1000,0x10)
 def test_ok(self):
  class E2(E):
   def read(self,addr,n): return struct.pack("<I",8) if n==4 else bytes(12)
  self.assertEqual(len(m.frame(E2(),0x1000,0x10)["cie_hex"]),24)
