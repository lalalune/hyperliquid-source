import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-foundation-p07-seqmap-rmp-readers/census.py',"expecting")
class T(unittest.TestCase):
 def target(self):
  fn=0x1000; ro_at=0x2000+64
  code=b"\x48\x8d\x05"+struct.pack("<i",ro_at-(fn+7))
  class Tg:
   rel={0x3000+24:fn}; fde={fn:fn+len(code)}; sec={".rodata":(0x2000,0,128)}
   def read(self,a,n):
    if a==fn: return code
    return b"x"*n
  return Tg()
 def test_bug(self):
  self.assertEqual(m.expecting(self.target(),0x3000),[b"x"*64])
 def test_ok(self):
  self.assertEqual(m.expecting(self.target(),0x9999),[])
