import ast,bisect,collections,glob,hashlib,json,os,re,struct,subprocess,tempfile,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-foundation-p07-cgu4-slice-drops/census.py',"occupied")
class T(unittest.TestCase):
 def hit(self):
  d=Path(tempfile.mkdtemp()); m.HERE=d
  (d/"plan.json").write_text(json.dumps({"prefix":"mine-"}))
  (d/"scope.tsv").write_text("start\n0x5000\n")
  wins=[{"start":0x1000,"end":0x9000,"target":"node115","id":"other-long"}]
  wins+=[{"start":0x2000+16*i,"end":0x2008+16*i,"target":"node115","id":f"other-{i}"} for i in range(6)]
  reg={"windows":wins}
  m.base=type("B",(),{"ROOT":d,"bisect":bisect,"byte_progress":type("BP",(),{"load_registry":staticmethod(lambda root:reg)})()})()
  return m.occupied()
 def test_bug(self):
  self.assertTrue(self.hit()(0x5000,0x5100))
 def test_ok(self):
  self.assertTrue(self.hit()(0x6000,0x6100))
