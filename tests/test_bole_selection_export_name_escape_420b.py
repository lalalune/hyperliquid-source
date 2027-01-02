import ast, csv, hashlib, json, os, re, struct, sys, types, unittest
from pathlib import Path
def grab(src, names):
    p = os.environ.get("MODULE_PATH") or str(Path(__file__).resolve().parents[1] / src)
    tree = ast.parse(Path(p).read_text())
    want = set(names)
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in want]
    g = dict(struct=struct, json=json, hashlib=hashlib, re=re, csv=csv, Path=Path,
             portable_name=lambda s: s)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), p, "exec"), g)
    ns = type('_NS', (), {})(); ns.__dict__ = g; return ns
m=grab('research/work-items/RE-001-node115-bole-three-attempt-selection/verify.py',('require', 'export_rows'))
import tempfile as _tf,types as _t
_td=_tf.mkdtemp();m.PACKET=Path(_td)
for _p in ('gnu','llvm'):(Path(_td)/('ok.'+_p+'.txt')).write_text('1000: 90  nop\n')
_img=_t.SimpleNamespace(get=lambda va,n:b'\x90')
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'escapes packet'):
   m.export_rows(_img,'../evil',0x1000,0x1001)
 def test_ok(self):
  self.assertEqual(m.export_rows(_img,'ok',0x1000,0x1001),[(0x1000,b'\x90','nop')])
