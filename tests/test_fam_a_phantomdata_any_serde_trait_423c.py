import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-foundation-p07-fam-a-bytes-rows/census.py',"attribution"); m.plain_attribution=lambda s,p,t:(None,None)
class T(unittest.TestCase):
 def test_bug(self):
  self.assertEqual(m.attribution("<core::marker::PhantomData<T> as serde_core::ser::Serialize>::serialize",{},b""),(None,None))
 def test_ok(self):
  self.assertEqual(m.attribution("<core::marker::PhantomData<T> as serde_core::de::DeserializeSeed<'de, T>>::deserialize",{},b""),("foundation","vendored-crates"))
