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
m=grab('research/work-items/RE-001-node115-record20-equality/verify.py',"main")
m.tempfile=tempfile
class T(unittest.TestCase):
 def setup_packet(self,link_readme):
  td=tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup); root=Path(td.name)
  pkt=root/"packet"; pkt.mkdir()
  (pkt/"records.json").write_text("{}"); (pkt/"verify.py").write_text("x")
  if link_readme:
   outside=root/"outside.md"; outside.write_text("readme"); (pkt/"README.md").symlink_to(outside)
  else:
   (pkt/"README.md").write_text("readme")
  lines=[hashlib.sha256((pkt/n).read_bytes()).hexdigest()+"  "+n for n in ("README.md","records.json","verify.py")]
  (pkt/"MANIFEST.sha256").write_text("\n".join(lines)+"\n")
  m.HERE=pkt; m.ALLOWED=("README.md","records.json","verify.py")
  def gen(out):
   (out/"README.md").write_text("readme"); (out/"records.json").write_text("{}")
  m.producer=types.SimpleNamespace(generate=gen)
 def test_bug(self):
  self.setup_packet(True)
  with self.assertRaisesRegex(ValueError,"symlink"): m.main()
 def test_ok(self):
  self.setup_packet(False); m.main()
