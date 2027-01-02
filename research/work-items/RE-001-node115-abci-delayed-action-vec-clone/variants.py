"""Negative controls: rebuild the probe with one source change and compare <Vec<DelayedAction> as Clone>::clone with 0x5b43ab0
(relocation fields masked). Usage: python3 research/work-items/RE-001-node115-abci-delayed-action-vec-clone/variants.py (from the
repository root). Static only: the captured node binary is read, never executed."""
import importlib.util, os, shutil, sys
from pathlib import Path


def _rmtree_strict(path):
    """rmtree that tolerates a missing path but surfaces real deletion errors."""
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        pass

HERE = Path("research/work-items/RE-001-node115-abci-delayed-action-vec-clone")
spec = importlib.util.spec_from_file_location("delayed_action_vec_clone_build", HERE / "build.py")
b = importlib.util.module_from_spec(spec)
argv, sys.argv = sys.argv, sys.argv[:1]
spec.loader.exec_module(b)
sys.argv = argv
from byte_progress import compare

USE = "use node115_action_traits::Action;"
STAND_IN = ("macro_rules! action { ($($v:ident)*) => { pub enum Action { $($v([u64; 29]),)* } } }\n"
            "action!(" + " ".join("V%d" % i for i in range(226)) + ");\n"
            "impl Clone for Action { #[inline(never)] fn clone(&self) -> Self { std::hint::black_box(unsafe { std::ptr::read(self) }) } }\n"
            "impl Drop for Action { #[inline(never)] fn drop(&mut self) { std::hint::black_box(self); } }")
VARIANTS = [
    ("Action replaced by a 240-byte stand-in enum with an opaque out-of-line clone", lambda s: s.replace(USE, STAND_IN), False),
    ("expires_after: Option<u64> instead of Option<ExpiresAfter>", lambda s: s.replace("pub expires_after: Option<ExpiresAfter>", "pub expires_after: Option<u64>"), True),
    ("is_frontend dropped", lambda s: s.replace("pub is_frontend: bool, ", ""), True),
    ("committed probe", lambda s: s, True),
]
img = b.base.Image(Path(b.ELF).read_bytes())
tmp = Path(os.environ.get("TMPDIR", "work")).resolve() / "delayed-action-vec-clone-variants"
orig = (HERE / "probe/src/main.rs").read_text()
try:
    for name, edit, real_action in VARIANTS:
        src = edit(orig)
        assert src != orig or name == "committed probe", name
        (HERE / "probe/src/main.rs").write_text(src)
        probe = dict(b.PROBES[0])
        if not real_action:
            probe.pop("calls")
            probe["calls"] = "Action$u20$as$u20$core..clone..Clone$GT$5clone"
        try:
            fns = b.compile_probe(0, tmp, [probe])
        except SystemExit as e:
            print(name, "->", e)
            continue
        nm, body_bytes, rels = fns["vec_clone"]
        n = len(body_bytes)
        res = compare(body_bytes, img.rd(0x5B43AB0, n), rels) if n == 659 else None
        print(name, "-> length", n, "(target 659)", "" if res is None else "non-relocation differences %d" % len(res["non_relocation_difference_offsets"]))
finally:
    (HERE / "probe/src/main.rs").write_text(orig)
    _rmtree_strict(tmp)
