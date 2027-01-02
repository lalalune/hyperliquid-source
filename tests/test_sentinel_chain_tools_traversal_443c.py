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
m=grab('research/work-items/RE-001-sentinel-chain-dispatch-115/verify.py',"main","check")
td=tempfile.TemporaryDirectory(); base=Path(td.name); packet=base/'packet'; packet.mkdir()
data=b'\x90\x90'; (base/'bin').write_bytes(data); (base/'outside.txt').write_text('x')
m.BIN=base/'bin'; m.DIGEST=hashlib.sha256(data).hexdigest(); m.PACKET=packet; m.ROOT=base
m.WINDOWS={}; m.GATE={}
census={label:dict(direct_calls=[],tail_jumps=[]) for label in ('sentinel70','sentinel78','sentinel98')}
(packet/'records.json').write_text(json.dumps(dict(census=census)))
def check_output(cmd,*a,**k): return json.dumps(census)
m.subprocess=types.SimpleNamespace(check_output=check_output,run=lambda *a,**k: types.SimpleNamespace(returncode=0,stdout='tests passed'))
def build(extra=()):
 rows=[f"{hashlib.sha256((packet/'records.json').read_bytes()).hexdigest()}  records.json"]
 (packet/'MANIFEST.sha256').write_text('\n'.join(list(extra)+rows)+'\n')
class T(unittest.TestCase):
 def test_bug(self):
  build(extra=[hashlib.sha256(b'x').hexdigest()+'  tools/../outside.txt']); self.assertRaises(SystemExit,m.main)
 def test_ok(self):
  build(); m.main()
