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
m=grab('research/work-items/RE-001-node115-foundation-map-bulk/verify.py',('inputs',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.bucket={'Build':lambda data:_B(data),'code_symbol':lambda build,label,sec:'_ZN12node115_base6l1_map18L1Map16from_unique_rows17h0E'}
class _B:
 def __init__(self,symbols): self.symbols=symbols
 def operands(self,sec): return [(0,1,0,('lbl','.text',0))]
class _P:
 def __init__(self,symbols): self._s=symbols
 def read_bytes(self): return self._s
class _D:
 def __init__(self,symbols): self._s=symbols
 def glob(self,pattern): return [_P(self._s)]
def _sym(i): return (f'_ZN4bulk7CASE{i:03d}5BUILD17habcE','.text.x',0)
def _run(symbols): return m.inputs(_D(symbols))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'duplicate layout root'):
   _run([_sym(i) for i in range(1,35)]+[_sym(1)])
 def test_ok(self):
  objects,roots=_run([_sym(i) for i in range(1,35)])
  self.assertEqual(len(roots),34)
