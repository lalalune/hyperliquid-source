"""RE-005: the node #115 IntoIter fold of a storage snapshot row conversion, relocation-qualified (403 B).

  rebuild.py --check       compare the committed bodies with the target FDEs and resolve every relocation
  rebuild.py --rebuild     recompile harness/ with rustc 1.95.0 and require identical outputs
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   controls that must not match, and a corrupted body

Bodies stay unlinked; call destinations are read from #115 and checked, not placed.
The caller 0x22b6070 is not matched; see README.md.
"""
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-serialization-vec-writer-twins"))
import fde_packet  # noqa: E402


def build(harness, w):
    """Allocator shim and fork model as default-CGU rlibs, then a ThinLTO binary with w["units"] CGUs."""
    cfg = [x for c in w.get("cfg", []) for x in ("--cfg", c)]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        ext = []
        for name, src in (("jem_shim", "jem_shim.rs"), ("size_model", w["lib"])):
            fde_packet.rustc("--crate-type=rlib", f"--crate-name={name}", "-Cembed-bitcode=yes",
                             "-o", tmp / f"lib{name}.rlib", harness / src, cwd=tmp)
            ext += ["--extern", f"{name}={tmp}/lib{name}.rlib"]
        fde_packet.rustc("--crate-type=bin", "--crate-name=app", "-Clto=thin", f"-Ccodegen-units={w['units']}",
                         "-Csave-temps", *cfg, *ext, "--out-dir", tmp, harness / w["prog"], cwd=tmp)
        return [f for o in sorted(tmp.glob("app.*.rcgu.o")) for f in fde_packet.Obj(o.read_bytes()).functions()]


FOLD = dict(lib="lib.rs", prog="fold.rs", units=16, va=0x2702d20,
            symbol=r"8IntoIter.*Iterator4fold.*4conv",
            callees={r"8IntoIter.*4Drop4drop": 0x2829d50, "16panic_in_cleanup": 0x1680cab})
WINDOWS = [FOLD]
NEGATIVES = [
    ("keyed variant with two fields (niche layout, in-place collect try_fold)", dict(FOLD, cfg=["neg_fields"],
     symbol=r"^_RINvXs4_NtNtCs\w+_5alloc3vec9into_iterINtB6_8IntoIter.*8try_fold")),
    ("caller conv (16 CGUs) against its #115 counterpart", dict(FOLD, va=0x22b6070, symbol=r"4conv$")),
    ("conv built with one codegen unit (fold inlined)", dict(FOLD, va=0x22b6070, units=1, symbol=r"4conv$")),
]

if __name__ == "__main__":
    fde_packet.main(__doc__, HERE, WINDOWS, NEGATIVES, build)
