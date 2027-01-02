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
m=grab('research/work-items/RE-001-tree-teardown-58-115/verify.py',('check_manifest', 'fail'))
class _F:
 def __init__(s,files,path=''): s.files=files; s.path=path
 def __truediv__(s,n): return _F(s.files,(s.path+'/'+str(n)).strip('/'))
 def read_text(s): return s.files[s.path]
 def read_bytes(s): return s.files[s.path]
_NAMES=['README.md','records.json','main.txt','frames.txt','relocations.txt','callers.tsv','export_excerpts.py','census.py','verify.py']
def _packet(dup):
 files={n:('x-'+n).encode() for n in _NAMES}
 lines=[hashlib.sha256(files[n]).hexdigest()+'  '+n for n in _NAMES]
 if dup: lines.append(lines[0])
 files['MANIFEST.sha256']=('\n'.join(lines)+'\n')
 return _F(files)
class T(unittest.TestCase):
 def test_bug(self):
  m.PACKET=_packet(True)
  with self.assertRaises((AssertionError,ValueError,SystemExit)):
   m.check_manifest()
 def test_ok(self):
  m.PACKET=_packet(False); m.check_manifest()
