import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-dboptions-groups-115/census.py',"scan_callers")
m.TEXT_OFF=0; m.TEXT_VA=0x1000
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"truncated call instruction"): m.scan_callers(b"\xe8\x01\x02",0x2000)
 def test_ok(self):
  data=b"\xe8"+struct.pack("<i",0x2000-0x1005)
  self.assertEqual(m.scan_callers(data,0x2000),[0x1000])
