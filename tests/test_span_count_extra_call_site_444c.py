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
m=grab('research/work-items/RE-001-span-count-predicate-115/verify.py',"check_records","fail")
td=tempfile.TemporaryDirectory(); packet=Path(td.name); m.PACKET=packet; m.DIGEST='abc'
def build(sites): (packet/'records.json').write_text(json.dumps(dict(task='RE-001',predicate=dict(address='0x5f6ea90'),call_sites=[dict(site=x) for x in sites],artifact_sha256='abc')))
class T(unittest.TestCase):
 def test_bug(self):
  build(['0x5fa159d','0xdead']); self.assertRaisesRegex(AssertionError,'sole site',m.check_records)
 def test_ok(self):
  build(['0x5fa159d']); m.check_records()
