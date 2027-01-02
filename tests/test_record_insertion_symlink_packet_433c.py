import argparse,ast,bisect,collections,glob,hashlib,io,json,os,re,struct,subprocess,sys,tempfile,types,unittest
from pathlib import Path
def grab(src,*names):
    p=os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1]/src)
    tree=ast.parse(Path(p).read_text())
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in names]
    x=types.SimpleNamespace(Machine=object,RAX='rax',RDI='rdi',RSI='rsi',RDX='rdx',RCX='rcx',R8='r8',MASK={8:(1<<64)-1},HEAP_BASE=0)
    g=dict(__file__=p,argparse=argparse,struct=struct,json=json,hashlib=hashlib,re=re,Path=Path,bisect=bisect,collections=collections,glob=glob,subprocess=subprocess,sys=sys,os=os,io=io,x=x)
    exec(compile(ast.Module(body=nodes,type_ignores=[]),p,"exec"),g)
    ns=type("_NS",(),{})(); ns.__dict__=g; return ns
m=grab('research/work-items/RE-001-node115-record-insertion/verify.py',"parse_manifest","verify")
import mmap as _mmap
m.mmap=_mmap
class T(unittest.TestCase):
 def setup_packet(self):
  td=tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup); root=Path(td.name)
  pkt=root/"packet"; pkt.mkdir()
  (pkt/"README.md").write_text("readme"); (pkt/"records.json").write_text("{}"); (pkt/"verify.py").write_text("x")
  lines=[]
  for n in ("README.md","records.json","verify.py"):
   lines.append(hashlib.sha256((pkt/n).read_bytes()).hexdigest()+"  "+n)
  (pkt/"MANIFEST.sha256").write_text("\n".join(lines)+"\n")
  m.ROOT=root; m.WHITELIST=("README.md","records.json","verify.py")
  target=root/"target"; target.write_bytes(b"x")
  m.bind=types.SimpleNamespace(TARGET=target,build_records=lambda d:{},json_text=lambda r:"{}",readme_text=lambda r:"readme")
  return root,pkt
 def test_bug(self):
  root,pkt=self.setup_packet(); link=root/"link"; link.symlink_to(pkt,target_is_directory=True)
  with self.assertRaisesRegex(ValueError,"symlink"): m.verify(link)
 def test_ok(self):
  root,pkt=self.setup_packet(); m.verify(pkt)
