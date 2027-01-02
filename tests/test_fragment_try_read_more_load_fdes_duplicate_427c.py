import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-fragment-buffered-reader-try-read-more-115/census.py',"load_fdes")
class FakeSub:
 out=""
 @staticmethod
 def check_output(cmd): return FakeSub.out.encode()
m.subprocess=FakeSub; m.BIN="/dev/null"
class T(unittest.TestCase):
 def test_bug(self):
  FakeSub.out="FDE pc=00001000..00001100\nFDE pc=00001000..00001200\n"
  with self.assertRaisesRegex(RuntimeError,"duplicate FDE"): m.load_fdes()
 def test_ok(self):
  FakeSub.out="FDE pc=00001000..00001100\nFDE pc=00001000..00001100\n"
  self.assertEqual(m.load_fdes(),{0x1000:0x1100})
