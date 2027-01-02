import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-dbimpl-validate-options-1arg-115/census.py',"_bin_path")
class T(unittest.TestCase):
 def test_bug(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"hl-node"; p.write_bytes(b"node115")
   m.BIN_WORK=Path(d)/"missing"; m.BIN_LFS=p
   m.ARTIFACT_SHA256=hashlib.sha256(b"node115").hexdigest()
   self.assertEqual(m._bin_path(),p)
 def test_none(self):
  with tempfile.TemporaryDirectory() as d:
   m.BIN_WORK=Path(d)/"a"; m.BIN_LFS=Path(d)/"b"; m.ARTIFACT_SHA256="0"*64
   with self.assertRaisesRegex(RuntimeError,"not materialized"): m._bin_path()
