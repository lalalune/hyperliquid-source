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
m=grab('research/work-items/RE-002-i11364-unwind-sweep-bridge-rows/verify.py',"sections","require")
td=tempfile.TemporaryDirectory(); m.SWEEP=Path(td.name); m.STARTS=(0x1000,)
blob=b'ABCD'
def make(off):
 (m.SWEEP/'bodies.bin').write_bytes(blob)
 rec=dict(start=0x1000,source_offset=off,end=0x1002,symbol='foo17h',relocations=[],source_body_sha256=hashlib.sha256(blob[off:off+2]).hexdigest())
 (m.SWEEP/'records.json').write_text(json.dumps(dict(records=[rec])))
class T(unittest.TestCase):
 def test_bug(self):
  make(-2); self.assertRaisesRegex(ValueError,'negative source offset',lambda:list(m.sections()))
 def test_ok(self):
  make(0); self.assertEqual(list(m.sections())[0][2],b'AB')
