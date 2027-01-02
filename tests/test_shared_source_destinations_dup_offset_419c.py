import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-shared-source-rule-h-census/census.py',"sec_of","rd32","relocs_of","destinations")
m.PC_RELATIVE=(2,); m.B=bytes(64); m.SECS=[dict(address=0x1000,size=64,offset=0)]; m._cache={}
class T(unittest.TestCase):
 def test_bug(self):
  w=dict(start=0x1000,relocations=[dict(kind=2,offset=4),dict(kind=2,offset=4)])
  with self.assertRaisesRegex(ValueError,"duplicate relocation offset"): m.destinations(w)
 def test_ok(self):
  w=dict(start=0x1000,relocations=[dict(kind=2,offset=4)])
  self.assertEqual(m.destinations(w),{4:0x1004})
