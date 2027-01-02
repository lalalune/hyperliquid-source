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
m=grab('research/work-items/RE-001-node115-two-span-projection/verify.py',())
import tempfile
def run_packet(symlink):
 td=tempfile.TemporaryDirectory(); root=Path(td.name)
 for n in ("README.md","records.json","verify.py"): (root/n).write_text("x-"+n)
 manifest="\n".join(hashlib.sha256((root/n).read_bytes()).hexdigest()+"  "+n for n in ("README.md","records.json","verify.py"))+"\n"
 if symlink:
  outside=root.parent/(root.name+"-manifest"); outside.write_text(manifest); (root/"MANIFEST.sha256").symlink_to(outside)
 else: (root/"MANIFEST.sha256").write_text(manifest)
 src=Path(os.environ["MODULE_PATH"]).read_text()
 exec(compile(src,str(root/"verify.py"),"exec"),{"__file__":str(root/"verify.py"),"__name__":"__main__"})
 return td
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises(SystemExit):
   run_packet(True)
 def test_ok(self):
  run_packet(False)
