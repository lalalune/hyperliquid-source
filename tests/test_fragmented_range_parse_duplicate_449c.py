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
m=grab('research/work-items/RE-001-fragmented-range-tombstones-115/verify.py',"parse_instructions")
m.INSTR_RE=re.compile(r"^\s+([0-9a-f]+):\t([0-9a-f ]*?)\t(.*)$"); m.CONT_RE=re.compile(r"^\s+([0-9a-f]+):\t([0-9a-f ]+?)\s*$")
class T(unittest.TestCase):
 def test_bug(self):
  self.assertRaisesRegex(ValueError,'duplicate instruction',lambda:m.parse_instructions(' 1000:\t90 \tnop\n 1000:\tcc \tint3\n'))
 def test_ok(self):
  self.assertEqual(m.parse_instructions(' 1000:\t90 \tnop\n 1001:\tcc \tint3\n'),{0x1000:'90',0x1001:'cc'})
