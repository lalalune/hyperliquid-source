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
m=grab('research/work-items/RE-001-node115-foundation-map-layouts/verify.py',('verify',))
m.require=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
m.SPECIALIZATIONS={0x1000:('or_default',111,222)}
m.compare=lambda s,t,masks:dict(relocation_qualified=True)
m.shared={'inspect_operands':lambda *a:[dict(source_helper='a$12insert_entry',destination=hex(111)),dict(source_helper='b$10insert_mut',destination=hex(222)),dict(target_location='base/src/l1_map/entry.rs:64:17'),dict(literal='Out of bounds access'),dict(expect_failed='0x1680bd0')],'sha':lambda b:'h'}
class _Im:
 blob=b'abcd'
 def exact_fde(self,start): return (start,start+4)
 def offset(self,start): return 0
class _Build:
 def __init__(self,entries): self.entries=entries; self.functions={'x10or_default17habc':(b'abcd',[{}]*5)}
 def layout_roots(self): return {'x10or_default17habc':['r::DEFAULT']}
def _run(entries): return m.verify(_Im(),_Build(entries))
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(ValueError,'no production match'):
   _run({})
 def test_ok(self):
  records,rebuilt=_run({4:['x10or_default17habc']})
  self.assertEqual(len(records),1)
  self.assertEqual(bytes(rebuilt),b'abcd')
