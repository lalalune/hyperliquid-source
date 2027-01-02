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
m=grab('research/work-items/RE-001-node115-risk-px-allowed-diff-4488e00/verify.py',('extract_rlib_members',))

import tempfile
def load_mod():
    src = Path(os.environ["MODULE_PATH"]).read_text()
    g = {"__file__": os.environ["MODULE_PATH"], "__name__": "mod435b"}
    exec(compile(src, os.environ["MODULE_PATH"], "exec"), g)
    return g
def make_packet(td, names, extra=None, upper=False, final_nl=True, symlink=None):
    root = Path(td)
    for n in names:
        (root/n).write_text("content-"+n)
    if symlink:
        outside = root.parent/(root.name+"-outside.txt"); outside.write_text("content-"+symlink)
        (root/symlink).unlink(); (root/symlink).symlink_to(outside)
    lines = []
    for n in names:
        h = hashlib.sha256((root/n).read_bytes()).hexdigest()
        lines.append((h.upper() if upper else h) + "  " + n)
    (root/"MANIFEST.sha256").write_text("\n".join(lines) + ("\n" if final_nl else ""))
    if extra:
        (root/extra).write_text("surprise")
    return root
def run_script(root):
    src = Path(os.environ["MODULE_PATH"]).read_text()
    exec(compile(src, str(root/"verify.py"), "exec"), {"__file__": str(root/"verify.py"), "__name__": "__main__"})

def ar_member(name, body, declared=None):
    size = len(body) if declared is None else declared
    hdr = (name.ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "100644".ljust(8) + str(size).ljust(10) + "`\n")
    return hdr.encode() + body + (b"\n" if len(body) % 2 else b"")
class T(unittest.TestCase):
 def test_bug(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'x.rlib'; p.write_bytes(b'!<arch>\n'+ar_member('a.o/',b'abc',declared=10))
   with self.assertRaises(ValueError):
    list(m.extract_rlib_members(p))
 def test_ok(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'x.rlib'; p.write_bytes(b'!<arch>\n'+ar_member('a.o/',b'abcd'))
   self.assertEqual(list(m.extract_rlib_members(p)),[('a.o',b'abcd')])
