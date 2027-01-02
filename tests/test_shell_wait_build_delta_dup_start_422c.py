import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-i11389-foundation-shell-wait-inner-drop/census.py',"build_delta"); m.WINDOW_PREFIX="w-"; m.REL="packet"
def rec(start): return dict(qualified=True,start=start,end=start+16,callers=["c"],target_body_sha256="t",offset=0,length=16,body_sha256="b")
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"duplicate record start"): m.build_delta([rec(0x1000),rec(0x1000)],"b","c")
 def test_ok(self):
  d=m.build_delta([rec(0x1000),rec(0x2000)],"b","c"); self.assertEqual([w["id"] for w in d["windows"]],["w-1000","w-2000"])
