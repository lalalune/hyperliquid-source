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
m=grab('research/work-items/RE-001-node115-rng-fallback-compose/verify.py',('verify',))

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

import sys, types
def setup(corruptions):
    td=tempfile.TemporaryDirectory(); root=Path(td.name)
    comp={"cases":2,"wrong_rounds_detected":1,"wrong_counter_detected":1,"wrong_stream_detected":1,"wrong_key_detected":1,"captured_target_executed":False,"words":8,"words_per_case":4}
    (root/"records.json").write_text(json.dumps({"target_sha256":"PIN","issue":3906,"comparison":comp}))
    m.PIN="PIN"; m.HERE=root; m.ROOT=root; m.sys=sys; m.os=os
    m.shutil=types.SimpleNamespace(which=lambda x:"/bin/rustup")
    native={"target_sha256":"PIN","semantic_corruptions_rejected":corruptions}
    def fake_run(cmd, env=None):
        if "rng-refill-contract" in " ".join(cmd):
            return types.SimpleNamespace(stdout=json.dumps(native))
        if cmd[1:2]==["which"]:
            return types.SimpleNamespace(stdout="/bin/rustc\n")
        return types.SimpleNamespace(stdout=json.dumps(comp)+"\n")
    m.run=fake_run
    return td
class T(unittest.TestCase):
 def test_bug(self):
  td=setup(['same']*13)
  with self.assertRaises(ValueError):
   m.verify(Path('target'))
  td.cleanup()
 def test_ok(self):
  td=setup(['c%d'%i for i in range(13)])
  self.assertEqual(m.verify(Path('target'))['issue'],3906)
  td.cleanup()
