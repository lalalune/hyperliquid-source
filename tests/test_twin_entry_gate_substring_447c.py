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
m=grab('research/work-items/RE-001-twin-entry-sum-getters-115/verify.py',"main","check")
td=tempfile.TemporaryDirectory(); root=Path(td.name); packet=root/'packet'; packet.mkdir()
raw=bytes.fromhex('e89972eeff'); data=raw+b'\x00'*32; binp=root/'bin'; binp.write_bytes(data)
m.BIN=binp; m.ROOT=root; m.PACKET=packet; m.DIGEST=hashlib.sha256(data).hexdigest(); m.WINDOWS={}; m.GATE={0x1000:raw}
(packet/'MANIFEST.sha256').write_text('')
(packet/'records.json').write_text(json.dumps(dict(census={k:dict(direct_calls=0,tail_jumps=0) for k in ('getter_a','getter_b','leaf')})))
state={}
def check_output(args,**k):
 if 'objdump' in args[0]: return state['text']
 return json.dumps({k:dict(direct_calls=0,tail_jumps=0) for k in ('getter_a','getter_b','leaf')})
m.subprocess=types.SimpleNamespace(check_output=check_output,run=lambda *a,**k: types.SimpleNamespace(stdout='tests passed',returncode=0))
class T(unittest.TestCase):
 def test_bug(self):
  state['text']=' 1000:\t90 90 \tnop # e8 99 72 ee ff\n'; self.assertRaises(SystemExit,m.main)
 def test_ok(self):
  state['text']=' 1000:\te8 99 72 ee ff \tcall 2000\n'; self.assertEqual(m.main(),0)
