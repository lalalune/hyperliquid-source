import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    x=types.SimpleNamespace(Machine=object,RAX='rax',RDI='rdi',RSI='rsi',RDX='rdx',RCX='rcx',R8='r8',MASK={8:(1<<64)-1},HEAP_BASE=0)
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io,x=x)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-oracle-entry-lifecycle/verify.py',"check_facts","require")
class T(unittest.TestCase):
 def img(self,name_off):
  secs=[{'name':'.dynsym','address':0x1000,'size':24},{'name':'.dynstr','address':0x2000,'size':4}]
  return types.SimpleNamespace(sections=secs,get=lambda a,s: struct.pack("<I",name_off) if a==0x1000 else b"name\0"[:s])
 def test_bug(self):
  packet={'facts':[{'address':'3000','kind':'import','name':'name','label':'imp'}]}
  with self.assertRaises(ValueError): m.check_facts(self.img(100),{0x3000:(6,0)},packet,None)
 def test_ok(self):
  packet={'facts':[{'address':'3000','kind':'import','name':'nam','label':'imp'}]}
  img=self.img(0); img.get=lambda a,s: struct.pack("<I",0) if a==0x1000 else b"nam\0"[:s]
  m.check_facts(img,{0x3000:(6,0)},packet,None)
