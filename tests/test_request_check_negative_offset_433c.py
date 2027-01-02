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
m=grab('research/work-items/RE-001-node115-request-entry-registration/verify.py',"need","check")
m.SHA="x"; m.sha=lambda b:hashlib.sha256(b).hexdigest()
m.compare=lambda c,t,r:{"relocation_qualified":c==t,"bytes":len(c),"raw_equal_bytes":len(c),"equal_non_relocation_bytes":len(c),"non_relocation_bytes":len(c)}
node=types.SimpleNamespace(fde=lambda s:{"end":s+4,"lsda":None},read=lambda va,n:b"ABCD")
def doc(off):
 h=hashlib.sha256(b"ABCD").hexdigest()
 return {"node_sha256":"x","records":[{"role":"r","start":0x1000,"end":0x1004,"frame":{"lsda":None},"source_offset":off,"source_body_sha256":h,"target_body_sha256":h,"lsda_bytes":0,"lsda_sha256":"","relocations":[]}]}
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(SystemExit): m.check(node,doc(-4),b"ABCD")
 def test_ok(self):
  self.assertTrue(m.check(node,doc(0),b"ABCD"))
