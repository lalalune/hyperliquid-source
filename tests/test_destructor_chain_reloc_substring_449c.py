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
m=grab('research/work-items/RE-001-destructor-chain-519d0-115/verify.py',"check_relocations","fail")
td=tempfile.TemporaryDirectory(); packet=Path(td.name); m.PACKET=packet; m.BINARY=Path('bin')
(packet/'relocations.txt').write_text('')
state={}
m.subprocess=types.SimpleNamespace(run=lambda *a,**k: types.SimpleNamespace(stdout=state['text'],returncode=0))
class T(unittest.TestCase):
 def test_bug(self):
  state['text']='000000015d519d00 0000000000000008 R_X86_64_RELATIVE 1234\n'; m.check_relocations()
 def test_ok(self):
  state['text']='0000000005d519d0 0000000000000008 R_X86_64_RELATIVE 1234\n'; self.assertRaisesRegex(AssertionError,'unexpected relocation',m.check_relocations)
