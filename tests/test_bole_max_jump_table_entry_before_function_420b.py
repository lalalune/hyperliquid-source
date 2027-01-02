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
m=grab('research/work-items/RE-001-node115-bole-max-amount/verify.py',('need', 'jump_table'))
class _Sec:
 name='.rodata';data_size=4
class _Text:
 name='.text.fn'
class _Syms:
 def get_symbol(self,i): return dict(st_shndx=1,st_value=4)
def _mk(addend):
 class _Rela:
  def iter_relocations(self): return [dict(r_offset=0,r_info_type=2,r_info_sym=1,r_addend=addend)]
 class _E:
  def get_section(self,i): return _Text() if i==1 else _Sec()
  def get_section_by_name(self,n): return _Syms() if n=='.symtab' else _Rela()
 return _E()
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaisesRegex(SystemExit,'before function'):
   m.jump_table(_mk(-8),dict(st_shndx=0),'fn')
 def test_ok(self):
  self.assertEqual(m.jump_table(_mk(8),dict(st_shndx=0),'fn'),[12])
