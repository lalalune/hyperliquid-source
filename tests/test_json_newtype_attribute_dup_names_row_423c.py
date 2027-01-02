import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-foundation-p07-json-newtype-maps/census.py',"attribute","record_of")
class T(unittest.TestCase):
 def setup_dir(self,names):
  d=Path(tempfile.mkdtemp()); m.HERE=d
  (d/"plan.json").write_text(json.dumps({"owners":[]})); (d/"names.tsv").write_text(names)
  (d/"census.json").write_text(json.dumps({"windows":[]}))
 def test_bug(self):
  self.setup_dir("start\tbody_sha256\tv0_symbols\n0x1000\ta\tsym1\n0x1000\tb\tsym2\n")
  with self.assertRaisesRegex(ValueError,"duplicate names.tsv start"): m.attribute()
 def test_ok(self):
  self.setup_dir("start\tbody_sha256\tv0_symbols\n0x1000\ta\tsym1\n"); m.attribute()
