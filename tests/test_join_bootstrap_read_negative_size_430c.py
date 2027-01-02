import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-join-bootstrap-proof/verify.py',"read")
class T(unittest.TestCase):
 def setup(self):
  m.raw=b"\x90"*64
  m.elf=types.SimpleNamespace(get_section_by_name=lambda n:{"sh_addr":0x1000,"sh_size":64,"sh_offset":0})
 def test_bug(self):
  self.setup()
  with self.assertRaises(AssertionError): m.read(".text",0x1000,-1)
 def test_ok(self):
  self.setup(); self.assertEqual(m.read(".text",0x1000,4),b"\x90"*4)
