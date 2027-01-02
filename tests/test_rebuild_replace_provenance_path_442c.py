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
m=grab('research/work-items/RE-001-rebuild-replace-56120-115/verify.py',"main","fail")

td=tempfile.TemporaryDirectory(); base=Path(td.name); packet=base/'packet'; packet.mkdir(); (base/'provenance').mkdir()
data=b'\x90\x90\x90\x90'; (base/'bin').write_bytes(data)
m.BIN=base/'bin'; m.ROOT=base; m.PACKET=packet; m.DIGEST=hashlib.sha256(data).hexdigest()
m.EXEC=[]; m.EXPECTED_RELOCS={}
def prov(entries): (base/'provenance'/'artifacts.json').write_text(json.dumps(dict(files=entries)))
prov([dict(path='artifacts/node/115/hl-node',sha256=m.DIGEST)])
def build(files,extra_rows=(),dirs=()):
 for p in list(packet.iterdir()):
  p.rmdir() if p.is_dir() and not p.is_symlink() else p.unlink()
 for n,c in files.items(): (packet/n).write_text(c)
 for d in dirs: (packet/d).mkdir()
 rows=[f"{hashlib.sha256((packet/n).read_bytes()).hexdigest()}  {n}" for n in sorted(files)]
 (packet/'MANIFEST.sha256').write_text('\n'.join(list(extra_rows)+rows)+'\n')
def run(cmd,*a,**k):
 if any('export_excerpts' in str(x) for x in cmd):
  for p in packet.iterdir():
   if p.is_file(): (Path(cmd[-1])/p.name).write_bytes(p.read_bytes())
  return types.SimpleNamespace(stdout='',returncode=0)
 if any('frames' in str(x) for x in cmd):
  return types.SimpleNamespace(stdout=(packet/'frames.txt').read_text(),returncode=0)
 return types.SimpleNamespace(stdout='',returncode=0)
m.subprocess=types.SimpleNamespace(run=run)
def fake_importlib(populate):
 def spec(name,path):
  return types.SimpleNamespace(name=name,loader=types.SimpleNamespace(exec_module=lambda mod: populate(mod,name)))
 m.importlib=types.SimpleNamespace(util=types.SimpleNamespace(spec_from_file_location=spec,module_from_spec=lambda s: types.SimpleNamespace()))

m.EXCERPTS={}; m.EXPECTED_SITES={}
def pop(mod,name):
 class Ref:
  owners=2
  def __init__(self,name): pass
 class Dest: pass
 class Singleton: pass
 def apply(dest,x,y,single,cb):
  cb(("return_no_release",)); new=types.SimpleNamespace(sub=object(),singleton_link="record_a+0x10"); dest.view=new.sub; dest.owner=new; return new
 mod.Ref,mod.Dest,mod.Singleton,mod.apply=Ref,Dest,Singleton,apply
fake_importlib(pop)
build({'frames.txt':'pc=1..2\n','records.json':'{}'})

class T(unittest.TestCase):
 def test_bug(self):
  prov([dict(path='artifacts/other.bin',sha256=m.DIGEST)]); self.assertRaises(SystemExit,m.main)
 def test_ok(self):
  prov([dict(path='artifacts/node/115/hl-node',sha256=m.DIGEST)]); m.main()
