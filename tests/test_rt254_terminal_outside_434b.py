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
m=grab('research/work-items/RE-001-node115-return-tag-family-c254-c257/verify.py',('main',))

import sys, tempfile, types
def run_verify(families, size=0x2000):
    src = Path(os.environ["MODULE_PATH"]).read_text()
    sha = re.search(r'SHA\s*=\s*"([0-9a-f]{64})"', src).group(1)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root/"artifacts/node/115").mkdir(parents=True)
        (root/"artifacts/node/115/hl-node").write_bytes(bytes(i % 256 for i in range(size)))
        pkt = root/"research/work-items/pkt"; pkt.mkdir(parents=True)
        (pkt/"records.json").write_text(json.dumps({"sha256": sha, "families": families}))
        fake = types.ModuleType("hashlib")
        fake.sha256 = lambda data=b"": types.SimpleNamespace(hexdigest=lambda: sha)
        old = sys.modules.get("hashlib"); sys.modules["hashlib"] = fake
        try:
            exec(compile(src, str(pkt/"verify.py"), "exec"), {"__file__": str(pkt/"verify.py"), "__name__": "__main__"})
        finally:
            sys.modules["hashlib"] = old
def fam(i=0, **over):
    base = i*0x10
    b = lambda off, n=4: bytes((base+off+j) % 256 for j in range(n)).hex()
    f = {"id": f"f{i}", "start": format(0x1000+base,"x"), "end": format(0x1010+base,"x"),
         "call": format(0x1000+base,"x"), "call_bytes": b(0),
         "terminal": format(0x1004+base,"x"), "terminal_bytes": b(4),
         "ret": format(0x1008+base,"x"), "ret_bytes": b(8)}
    f.update(over); return f
def fams(**over):
    out = [fam(i) for i in range(4)]; out[0] = fam(0, **over); return out
def upper(fs):
    return [{**f, **{k: f[k].upper() for k in f if k.endswith("_bytes")}} for f in fs]
class T(unittest.TestCase):
 def test_bug(self):
  with self.assertRaises((SystemExit,AssertionError)):
   run_verify(fams(terminal='1800', terminal_bytes='00010203'))
 def test_ok(self):
  run_verify([fam(i) for i in range(4)])
