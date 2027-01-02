import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-db-options-options-ctor-115/census.py',"_bin_path")
class T(unittest.TestCase):
 def test_bug(self):
  d=Path(tempfile.mkdtemp()); f=d/"hl-node"; f.write_bytes(b"hi")
  m.BIN_WORK=d; m.BIN_LFS=f; m.ARTIFACT_SHA256=hashlib.sha256(b"hi").hexdigest()
  self.assertEqual(m._bin_path(),f)
 def test_ok(self):
  d=Path(tempfile.mkdtemp()); f=d/"hl-node"; f.write_bytes(b"hi")
  m.BIN_WORK=f; m.BIN_LFS=d/"absent"; m.ARTIFACT_SHA256=hashlib.sha256(b"hi").hexdigest()
  self.assertEqual(m._bin_path(),f)
