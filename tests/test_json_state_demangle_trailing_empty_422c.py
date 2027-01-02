import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-foundation-p07-json-state-readers/census.py',"demangle")
class FakeSub:
 @staticmethod
 def run(cmd,input,capture_output,text,check):
  return type("R",(),{"stdout":"".join(x+"\n" for x in input.split("\n"))})()
m.subprocess=FakeSub
class T(unittest.TestCase):
 def test_bug(self):
  self.assertEqual(m.demangle(["a::b","c::d"]),["a::b","c::d"])
 def test_ok(self):
  self.assertEqual(m.demangle(["only::one"]),["only::one"])
