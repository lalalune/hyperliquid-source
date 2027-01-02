import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-join-elf-proof/verify.py',"rule","require")
def entry():
 row={'pc':0x1000,'cfa':types.SimpleNamespace(reg=7,offset=16),16:types.SimpleNamespace(type='OFFSET',arg=-8)}
 return types.SimpleNamespace(get_decoded=lambda:types.SimpleNamespace(table=[row]))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(ValueError): m.rule(entry(),0x0fff,8)
 def test_ok(self):
  m.rule(entry(),0x1000,16)
