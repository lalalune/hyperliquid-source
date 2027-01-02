import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-writable-file-writer-update-file-checksum-115/census.py',"load_text")
class FakeSub:
 out=""
 @staticmethod
 def check_output(cmd): return FakeSub.out.encode()
m.subprocess=FakeSub
class T(unittest.TestCase):
 def setup(self,nbytes):
  d=Path(tempfile.mkdtemp()); f=d/"bin"; f.write_bytes(b"\x90"*nbytes); m._bin_path=lambda:str(f)
  FakeSub.out="  [ 1] .text PROGBITS 0000000000401000 000000 000010\n"
 def test_bug(self):
  self.setup(4)
  with self.assertRaisesRegex(RuntimeError,"truncated .text"): m.load_text()
 def test_ok(self):
  self.setup(16); self.assertEqual(len(m.load_text()[2]),16)
