import ast,bisect,collections,hashlib,json,os,re,struct,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-abi-error-3897e00/census.py',"entry")
class Sym(dict):
 name="x"
class Tab:
 def iter_symbols(self):
  return [Sym(st_value=0x1000,st_info={"type":"STT_FUNC"},st_size=1),Sym(st_value=0x1000,st_info={"type":"STT_FUNC"},st_size=2)]
class Elf:
 def get_section_by_name(self,n): return Tab()
class Img: elf=Elf(); fdes=[]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,"duplicate function symbol"): m.entry(Img(),10)
 def test_ok(self):
  class Tab2(Tab):
   def iter_symbols(self): return []
  class Elf2:
   def get_section_by_name(self,n): return Tab2()
  img=Img(); img.elf=Elf2()
  with self.assertRaises(ValueError): m.entry(img,10)
