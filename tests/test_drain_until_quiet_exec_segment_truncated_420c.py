import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-drain-until-quiet-51d10-115/census.py',"exec_segment")
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"truncated ELF header"): m.exec_segment(b"\x7fELF")
 def test_ok(self):
  data=bytearray(0x40+56)
  struct.pack_into("<Q",data,0x20,0x40); struct.pack_into("<HH",data,0x36,56,1)
  struct.pack_into("<IIQQQQQQ",data,0x40,1,5,0,0x1000,0x1000,0x100,0x100,0x1000)
  self.assertEqual(m.exec_segment(bytes(data)),(0,0x1000,0x100))
