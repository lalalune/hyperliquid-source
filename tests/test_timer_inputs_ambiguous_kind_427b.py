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
m=grab('research/work-items/RE-001-node115-foundation-timer/verify.py',('inputs',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
import tempfile
root=Path(tempfile.mkdtemp());here=root/'a'/'b'/'c';here.mkdir(parents=True)
mod=root/'src'/'node115-base'/'src';mod.mkdir(parents=True);(mod/'scheduled.rs').write_text('//!x')
(here/'driver.rs').write_text('d')
d=root/'in';d.mkdir();(d/'scheduled.rs').write_text('//x');(d/'driver.rs').write_text('d')
m.HERE=here;m.KINDS={'outer':('part',3,None)}
class O:
 data={'.text':b'abc'}
def run(names):
 m.scheduled={'objects':lambda directory:{n:(O(),'.text') for n in names}}
 return m.inputs(d)
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'timer input outer'):
   run(['xpart1','ypart2'])
 def test_ok(self):
  self.assertEqual(run(['xpart1'])[1],{'outer':'xpart1'})
