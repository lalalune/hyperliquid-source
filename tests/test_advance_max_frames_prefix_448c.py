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
m=grab('research/work-items/RE-001-advance-max-field-raise-115/verify.py',"check_frames","fail")
needles=["pc=0000000005f6f400..0000000005f6f424","pc=0000000005f6f430..0000000005f6f450","pc=0000000005e68fd0..0000000005e6b82a","pc=0000000005e82cc0..0000000005e844e1","pc=0000000005f9daf0..0000000005f9eccd","pc=0000000005f95b80..0000000005f98c8d"]
td=tempfile.TemporaryDirectory(); packet=Path(td.name); m.PACKET=packet; m.BINARY=Path('bin')
state={}
m.subprocess=types.SimpleNamespace(run=lambda *a,**k: types.SimpleNamespace(stdout=state['text'],returncode=0))
def build(extra):
 text='\n'.join(needles)+'\n'; (packet/'frames.txt').write_text(text); state['text']=text.replace(needles[0],needles[0]+extra)
class T(unittest.TestCase):
 def test_bug(self):
  build('0'); self.assertRaisesRegex(AssertionError,'FDE range missing',m.check_frames)
 def test_ok(self):
  build(''); m.check_frames()
