import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-i11355-w15n1-wei-format/collect.py',"read")
m.secs=[dict(sh_type="SHT_PROGBITS",sh_addr=0x1000,sh_size=16,sh_offset=0)]
m.b=bytes(range(16))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"read size must be positive"): m.read(0x1000,-1)
 def test_ok(self):
  self.assertEqual(m.read(0x1001,2)["hex"],"0102")
