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
m=grab('research/work-items/RE-001-ttl-option-maps-115/verify.py',"main","check")
td=tempfile.TemporaryDirectory(); root=Path(td.name); packet=root/'packet'; packet.mkdir()
data=b'x'; binp=root/'bin'; binp.write_bytes(data)
m.HERE=packet; m.ROOT=root; m.BIN=binp; m.DIGEST=hashlib.sha256(data).hexdigest(); m.SPOT_BYTES={}; m.CHECKS=0
sys.modules['census']=types.SimpleNamespace(main=lambda:None,PINNED_FDES=[])
sys.modules['export_excerpts']=types.SimpleNamespace(main=lambda:None)
sys.modules['gen_records']=types.SimpleNamespace(main=lambda:None)
sys.modules['fde_extents']=types.SimpleNamespace(eh_frame_records=lambda d:(None,[]))
m.subprocess=types.SimpleNamespace(run=lambda *a,**k: types.SimpleNamespace(stdout='x',returncode=0,stderr=''))
def build(escape):
 lines=[]
 for i in range(8):
  if escape:
   (root/f'o{i}.txt').write_text(str(i)); lines.append(hashlib.sha256(str(i).encode()).hexdigest()+f'  ../o{i}.txt')
  else:
   (packet/f'f{i}.txt').write_text(str(i)); lines.append(hashlib.sha256(str(i).encode()).hexdigest()+f'  f{i}.txt')
 (packet/'MANIFEST.sha256').write_text('\n'.join(lines)+'\n')
 (packet/'fn-6206ef0.objdump.txt').write_text('x')
 (packet/'records.json').write_text(json.dumps(dict(artifact_sha256=m.DIGEST,option_maps=[1]*5)))
class T(unittest.TestCase):
 def test_bug(self):
  build(True); self.assertRaisesRegex(AssertionError,'escapes packet',m.main)
 def test_ok(self):
  build(False); m.main()
