import ast, csv, hashlib, json, os, re, struct, sys, types, unittest
from pathlib import Path
def grab(src, names):
    p = os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1] / src)
    tree = ast.parse(Path(p).read_text())
    want = set(names)
    nodes = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in want]
    g = dict(struct=struct, json=json, hashlib=hashlib, re=re, csv=csv, Path=Path,
             portable_name=lambda s: s)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), p, "exec"), g)
    ns = type('_NS', (), {})(); ns.__dict__ = g; return ns
m=grab('research/work-items/RE-001-node115-foundation-message-init/verify.py',('context',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.LOG,m.CRIT,m.FLAT,m.NESTED=0x150c1e0,0x150c020,0x150c320,0x150c3c0
m.SITES={};m.STORE='ab'*51
m.entry={'context':lambda im,a:{'initializer':m.LOG if a==m.LOG else m.CRIT},'LOG':m.LOG,'CRITICAL':m.CRIT,'liner':{'imports':lambda im:{0x64df508:'memcpy'}}}
REFS={0x63fbf80:0x1000,0x63fbf70:0x2000}
def rd(im,addr,n):
 if addr==0x43ec01: return b'\xc0\xc0\x17/file_mod_time_tracker/\xc0\x05.json'
 if addr==0x63fbf88: return struct.pack('<Q',15)
 if addr==0x63fbf78: return struct.pack('<Q',13)
 if addr==0x1000: return b'crit_msg_ignore'
 if addr==0x2000: return b'bug_alert_ack'
 if addr in (0x154a360+0x371,0x1549e20+0x371): return bytes.fromhex(m.STORE)
 return bytes(n)
m.read=rd;m.sections=lambda blob:[];m.digest=lambda b:'x'
m.parse_lsda=lambda blob,secs,f:[dict(start=m.CRIT+s,end=m.CRIT+e,landing=(None if l is None else m.CRIT+l),action=a) for s,e,l,a in [(0,26,None,0),(26,43,421,0),(374,390,392,0),(395,413,415,1),(424,432,440,1),(432,446,None,0)]]
class Im:
 blob=b'x'
 def relative(self): return REFS
 def exact_fde(self,a): return a,a+1341
 def location(self,loc,refs): return ('base/src/crit_msg.rs',766 if loc==0x63fc1b8 else 767,13)
def frames(drop=None):
 return lambda blob,secs:(None,[dict(start=a,lsda=0x17623c if a==m.CRIT else 0) for a in (m.LOG,m.CRIT,m.FLAT,m.NESTED) if a!=drop])
class T(unittest.TestCase):
 def test_bug(self):
  m.eh_frame_records=frames(m.CRIT)
  with self.assertRaisesRegex(ValueError,'tracker frames'):
   m.context(Im())
 def test_ok(self):
  m.eh_frame_records=frames()
  self.assertEqual(m.context(Im())['lsda'],0x17623c)
