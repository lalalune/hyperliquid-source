import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-foundation-p07-indexmap-contains-key/census.py',"objects")
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"object directory not found"): m.objects("/nonexistent-422c-dir","crate")
 def test_ok(self):
  d=tempfile.mkdtemp(); self.assertEqual(m.objects(d,"crate"),[])
