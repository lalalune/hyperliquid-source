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
m=grab('research/work-items/RE-001-vector-destructor-5d5e220-115/verify.py',"check_frames","fail")
td=tempfile.TemporaryDirectory(); packet=Path(td.name); m.PACKET=packet; m.BINARY=Path('bin')
(packet/'frames.txt').write_text('pc=0000000005d5e220..0000000005d5e5c1\npc=0000000005d4cfd0..0000000005d4d041\n')
state={}
m.subprocess=types.SimpleNamespace(run=lambda *a,**k: types.SimpleNamespace(stdout=state['text'],returncode=0))
class T(unittest.TestCase):
 def test_bug(self):
  state['text']='pc=0000000005d5e220..0000000005d5e5c10\npc=0000000005d4cfd0..0000000005d4d041\n'; self.assertRaisesRegex(AssertionError,'frame range missing',m.check_frames)
 def test_ok(self):
  state['text']='pc=0000000005d5e220..0000000005d5e5c1\npc=0000000005d4cfd0..0000000005d4d041\n'; m.check_frames()
