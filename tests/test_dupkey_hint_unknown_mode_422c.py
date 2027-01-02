import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-foundation-dupkey-hint-order/census.py',"main")
calls=[]
class U: pass
u=U(); u.write=lambda *a:calls.append(a); u.verify=lambda *a:None; u.register=lambda *a:None
m.u=u
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(SystemExit,"usage: census.py"): m.main(["--bogus"])
  with self.assertRaisesRegex(SystemExit,"usage: census.py"): m.main([])
 def test_ok(self):
  m.main(["--write","out"]); self.assertEqual(calls,[("out",)])
