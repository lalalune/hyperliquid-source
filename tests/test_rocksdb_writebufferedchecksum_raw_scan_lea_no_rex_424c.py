import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-writable-file-writer-writebufferedwithchecksum-115/census.py',"raw_scan")
class T(unittest.TestCase):
 def test_bug(self):
  text=b"\x8d\x05"+struct.pack("<i",0x100)
  self.assertIn((0x1000,"lea",0x1000+6+0x100),list(m.raw_scan(0x1000,text)))
 def test_ok(self):
  text=b"\x48\x8d\x05"+struct.pack("<i",0x100)
  self.assertIn((0x1000,"lea",0x1000+7+0x100),list(m.raw_scan(0x1000,text)))
