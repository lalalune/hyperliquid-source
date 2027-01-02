import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-async-duration-step-2f760-115/verify.py',"segments","fail")
def elf(phnum,total):
 data=bytearray(total)
 struct.pack_into("<Q",data,0x20,0x40); struct.pack_into("<HH",data,0x36,56,phnum)
 if total>=0x40+56: struct.pack_into("<IIQQQQQQ",data,0x40,1,5,0x1000,0x400000,0x400000,0x200,0x200,0x1000)
 return bytes(data)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(ValueError): m.segments(elf(2,0x40+56))
 def test_ok(self):
  self.assertEqual(m.segments(elf(1,0x40+56)),[(0x400000,0x1000,0x200)])
