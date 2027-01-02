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
m=grab('research/work-items/RE-001-node115-slice20-equal/verify.py',"verify")
td=tempfile.TemporaryDirectory(); base=Path(td.name); packet=base/'packet'; root=base/'root'; packet.mkdir(); (root/'tools').mkdir(parents=True); (root/'tests').mkdir()
m.WHITELIST=frozenset({'README.md','records.json','verify.py','tools/node115_slice20_equal.py','tests/test_node115_slice20_equal.py','tools/elf_index.py','tools/fde_extents.py'})
m.PACKET_FILES={'README.md','records.json','verify.py','MANIFEST.sha256'}; m.NESTED_PACKETS=frozenset()
for n in m.WHITELIST:
 p=(root/n) if '/' in n else (packet/n); p.write_text('x')
rows=''.join(f"{hashlib.sha256(b'x').hexdigest()}  {n}\n" for n in sorted(m.WHITELIST))
m.subject=types.SimpleNamespace(collect=lambda p:{'metrics':{}},encoded_json=lambda r:b'x',readme=lambda r:b'x')
class T(unittest.TestCase):
 def test_bug(self):
  (base/'real.sha256').write_text(rows); (packet/'MANIFEST.sha256').symlink_to(base/'real.sha256'); self.assertRaisesRegex(ValueError,'symlink',lambda:m.verify(packet,root))
 def test_ok(self):
  (packet/'MANIFEST.sha256').unlink(); (packet/'MANIFEST.sha256').write_text(rows); self.assertEqual(m.verify(packet,root),{})
