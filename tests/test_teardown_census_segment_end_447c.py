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
m=grab('research/work-items/RE-001-teardown-558f0-115/verify.py',"main","fail")
td=tempfile.TemporaryDirectory(); root=Path(td.name); packet=root/'packet'; packet.mkdir(); (root/'provenance').mkdir()
data=bytes.fromhex('e800000000')+b'\x00'; binp=root/'bin'; binp.write_bytes(data)
m.BIN=binp; m.ROOT=root; m.PACKET=packet; m.DIGEST=hashlib.sha256(data).hexdigest()
m.EXCERPTS={'main.txt':(0x1000,0x1005)}; m.EXPECTED_SITES={0x1005:[(0x1000,'call')]}; m.EXPECTED_RELOCS={0x1005:[]}
(root/'provenance'/'artifacts.json').write_text(json.dumps(dict(files=[dict(path='artifacts/node/115/hl-node',sha256=m.DIGEST)])))
(packet/'main.txt').write_text(' 1000:\te8 00 00 00 00 \tcall 1005\n')
(packet/'frames.txt').write_text('pc=1000..1005\n')
(packet/'relocations.txt').write_text('')
(packet/'records.json').write_text('{}')
(packet/'export_excerpts.py').write_text('')
lines=[hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name for p in sorted(packet.iterdir())]
(packet/'MANIFEST.sha256').write_text('\n'.join(lines)+'\n')
def run(args,**k):
 if any('export_excerpts' in str(a) for a in args):
  tmp=Path(args[-1]); (tmp/'main.txt').write_text((packet/'main.txt').read_text()); (tmp/'frames.txt').write_text((packet/'frames.txt').read_text())
  return types.SimpleNamespace(stdout='',returncode=0)
 if 'readelf' in args[0] and '--debug-dump=frames' in args: return types.SimpleNamespace(stdout='pc=1000..1005\n',returncode=0)
 if 'objdump' in args[0]: return types.SimpleNamespace(stdout=' 1000:\te8 00 00 00 00 \tcall 1005\n',returncode=0)
 return types.SimpleNamespace(stdout='',returncode=0)
m.subprocess=types.SimpleNamespace(run=run)
model=types.SimpleNamespace(teardown=lambda *a: [('release','r'),('sized_delete','cell98',8),('cond_destroy',0),('delete_array','38'),('delete_array','28'),('delete_array','18')] if a[1]==0 else [('release','r'),('terminate',)])
tmod=types.SimpleNamespace()
counter=[0]
def spec_from(n,p):
 counter[0]+=1; return types.SimpleNamespace(loader=types.SimpleNamespace(exec_module=lambda mod:None),_mod=model if counter[0]%2 else tmod)
m.importlib=types.SimpleNamespace(util=types.SimpleNamespace(spec_from_file_location=spec_from,module_from_spec=lambda s:s._mod))
class T(unittest.TestCase):
 def test_bug(self):
  m.EXEC=[(0,0x1000,5)]; m.main()
 def test_ok(self):
  m.EXEC=[(0,0x1000,6)]; m.main()
