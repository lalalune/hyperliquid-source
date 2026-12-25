"""Negative controls for the stand-in field kinds: rebuild the probe with one struct line changed and compare <N as Clone>::clone
with 0x5b3fd50 (relocation fields masked). Usage: python3 research/work-items/RE-001-node115-alloc-node-tree-clone/variants.py (from the repository root). Static only."""
import importlib.util, os, re, shutil, sys
from pathlib import Path
HERE = Path("research/work-items/RE-001-node115-alloc-node-tree-clone")
spec = importlib.util.spec_from_file_location("node_tree_clone_build", HERE / "build.py")
b = importlib.util.module_from_spec(spec)
argv, sys.argv = sys.argv, sys.argv[:1]
spec.loader.exec_module(b)
sys.argv = argv
from byte_progress import compare

HEAD = "pub a: String, {b}, c: (u64, u64, u64, u64), d: String, {f}, g: f64, e: Vec<N>, {h}, {i}, j: String, k: f64, "
VARIANTS = [
    ("u8 flags, l: [u8; 17] declared before n: u8", HEAD.format(b="b: u8", f="f: u8", h="h: u8", i="i: u8") + "l: [u8; 17], n: u8"),
    ("u8 flags, n: u8, l: Option<[u8; 16]>", HEAD.format(b="b: u8", f="f: u8", h="h: u8", i="i: u8") + "n: u8, l: Option<[u8; 16]>"),
    ("bool flags, n: u8, l: [u8; 17]", HEAD.format(b="b: bool", f="f: bool", h="h: bool", i="i: bool") + "n: u8, l: [u8; 17]"),
    ("committed stand-in", HEAD.format(b="b: bool", f="f: bool", h="h: bool", i="i: bool") + "n: u8, l: Option<[u8; 16]>"),
]
img = b.base.Image(Path(b.ELF).read_bytes())
tmp = Path(os.environ.get("TMPDIR", "work")).resolve() / "node-tree-clone-variants"
orig = (HERE / "probe/src/main.rs").read_text()
try:
    for name, body in VARIANTS:
        src = re.sub(r"pub struct N \{.*?\}", "pub struct N { " + body + " }", orig, count=1, flags=re.S)
        (HERE / "probe/src/main.rs").write_text(src)
        try:
            fns = b.compile_probe(0, tmp, b.PROBES[:1])
        except SystemExit as e:
            print(name, "->", e)
            continue
        nm, body_bytes, rels = fns["node_clone"]
        n = len(body_bytes)
        res = compare(body_bytes, img.rd(0x5B3FD50, n), rels) if n == 971 else None
        print(name, "-> length", n, "(target 971)", "" if res is None else "non-relocation differences %d" % len(res["non_relocation_difference_offsets"]))
finally:
    (HERE / "probe/src/main.rs").write_text(orig)
    shutil.rmtree(tmp, ignore_errors=True)
