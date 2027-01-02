import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    x=types.SimpleNamespace(Machine=object,RAX='rax',RDI='rdi',RSI='rsi',RDX='rdx',RCX='rcx',R8='r8',MASK={8:(1<<64)-1},HEAP_BASE=0)
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io,x=x,types=types,tempfile=tempfile,HERE=Path('/nonexistent'),ROOT=Path('/nonexistent'))
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-foundation-rate-vote-split/verify.py',"literal","references")
def req(cond,msg):
 if not cond: raise AssertionError(msg)
m.require=req
sec=types.SimpleNamespace(name='.rodata',data_size=8,data=lambda: b'01234567')
elf=types.SimpleNamespace(get_section=lambda i: sec,get_section_by_name=lambda n: None)
class T(unittest.TestCase):
 def test_bug(self):
  sym=dict(st_shndx=1,st_value=-4,st_size=4,name='x'); self.assertRaisesRegex(AssertionError,'negative literal',lambda:m.literal(elf,sym,{}))
 def test_ok(self):
  sym=dict(st_shndx=1,st_value=2,st_size=3,name='x'); self.assertEqual(m.literal(elf,sym,{}),b'234'.hex())
