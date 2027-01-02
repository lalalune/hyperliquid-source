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
m=grab('research/work-items/RE-001-node115-part-foundation-21-proof/verify.py',())
import ast as _ast, os as _os
_p=_os.environ.get('MODULE_PATH') or str(Path(__file__).resolve().parents[1]/'research/work-items/RE-001-node115-part-foundation-21-proof/verify.py')
_t=_ast.parse(Path(_p).read_text())
_n=[x for x in _t.body if isinstance(x,_ast.ClassDef) and x.name=='Machine']
class _Base:
 pass
class _Cpu:
 Machine=_Base; U64=(1<<64)-1
_g={'cpu':_Cpu}
exec(compile(_ast.Module(body=_n,type_ignores=[]),_p,'exec'),_g)
Mach=_g['Machine']
class T(unittest.TestCase):
 def test_bug(self):
  mach=Mach.__new__(Mach); mach.flags=[None]*8
  self.assertEqual(mach.shift(0,1<<64,2,64),0)
 def test_ok(self):
  mach=Mach.__new__(Mach); mach.flags=[None]*8
  self.assertEqual(mach.shift(0,1<<63,2,64),2)
