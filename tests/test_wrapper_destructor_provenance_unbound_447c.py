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
m=grab('research/work-items/RE-001-wrapper-destructor-55a20-115/verify.py',"main","fail")
td=tempfile.TemporaryDirectory(); root=Path(td.name); (root/'provenance').mkdir(); packet=root/'packet'; packet.mkdir()
data=b'\x90\x90'; binp=root/'bin'; binp.write_bytes(data)
m.BIN=binp; m.ROOT=root; m.PACKET=packet; m.DIGEST=hashlib.sha256(data).hexdigest()
def prov(path): (root/'provenance'/'artifacts.json').write_text(json.dumps(dict(files=[dict(path=path,sha256=m.DIGEST)])))
class T(unittest.TestCase):
 def test_bug(self):
  prov('artifacts/other/tool'); self.assertRaises(SystemExit,m.main)
 def test_ok(self):
  prov('artifacts/node/115/hl-node'); self.assertRaises(FileNotFoundError,m.main)
