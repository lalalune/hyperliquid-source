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
m=grab('research/work-items/RE-001-skiplist-rep-factory-115/verify.py',"check_relocations","fail")
td=tempfile.TemporaryDirectory(); packet=Path(td.name); m.PACKET=packet; m.BINARY=Path('bin'); m.EXPECTED_RELATIVE={}; m.EXPECTED_CENSUS=[]
fresh='\n'.join('%x 0 R_X86_64_RELATIVE %x'%(i,0x1000+i) for i in range(89))+'\n'
m.subprocess=types.SimpleNamespace(run=lambda *a,**k: types.SimpleNamespace(stdout=fresh,returncode=0))
def build(rows): (packet/'relocations.txt').write_text(''.join('%x x y %x\n'%(i,0x1000+i) for i in rows))
class T(unittest.TestCase):
 def test_bug(self):
  build(list(range(88))+[0]); self.assertRaisesRegex(AssertionError,'duplicate relocation',m.check_relocations)
 def test_ok(self):
  build(list(range(89))); m.check_relocations()
