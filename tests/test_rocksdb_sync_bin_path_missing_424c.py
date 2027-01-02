import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/re-002-node115-rocksdb-writable-file-writer-sync-115/census.py',"_bin_path")
class T(unittest.TestCase):
 def setup(self,make):
  d=Path(tempfile.mkdtemp()); m.__file__=str(d/"x"/"y"/"z"/"census.py")
  art=d/"artifacts"/"node"/"115"; art.mkdir(parents=True)
  if make: (art/"hl-node").write_bytes(b"hi")
  m.tool=type("Tool",(),{"ARTIFACT_SHA256":hashlib.sha256(b"hi").hexdigest()})()
  return art/"hl-node"
 def test_bug(self):
  self.setup(False)
  with self.assertRaisesRegex(RuntimeError,"not materialized"): m._bin_path()
 def test_ok(self):
  exp=self.setup(True); self.assertEqual(m._bin_path(),exp)
