import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-dbimpl-switch-memtable-115/census.py',"load_text")
class FakeSub:
 out=""
 @staticmethod
 def check_output(cmd): return FakeSub.out.encode()
m.subprocess=FakeSub
class T(unittest.TestCase):
 def setup(self,size):
  d=Path(tempfile.mkdtemp()); f=d/"hl-node"; f.write_bytes(b"\x90"*0x20)
  m._bin_path=lambda: f
  FakeSub.out=f"  [ 1] .text PROGBITS 0000000000401000 000000 {size:06x}\\n"
 def test_bug(self):
  self.setup(0)
  with self.assertRaisesRegex(RuntimeError,"zero-size"): m.load_text()
 def test_ok(self):
  self.setup(0x10); self.assertEqual(len(m.load_text()[2]),0x10)
