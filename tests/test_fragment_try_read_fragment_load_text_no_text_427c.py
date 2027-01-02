import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-fragment-buffered-reader-try-read-fragment-115/census.py',"load_text")
class FakeSub:
 out=""
 @staticmethod
 def check_output(cmd): return FakeSub.out.encode()
m.subprocess=FakeSub; m.BIN="/dev/null"
class T(unittest.TestCase):
 def test_bug(self):
  FakeSub.out="  [ 1] .data PROGBITS 00001000 001000 000100\n"
  with self.assertRaisesRegex(RuntimeError,"no .text"): m.load_text()
 def test_ok(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"bin"; p.write_bytes(b"\x90"*0x20); m.BIN=str(p)
   FakeSub.out="  [ 1] .text PROGBITS 00001000 000000 000010\n"
   self.assertEqual(m.load_text(),(0x1000,0,b"\x90"*0x10))
