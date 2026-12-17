"""RE-005: three node #115 two-pass encode_to_vec functions, relocation-qualified (1,470 B).

  rebuild.py --check       compare the committed bodies with the target FDEs and resolve every relocation
  rebuild.py --rebuild     recompile harness/ with rustc 1.95.0 and require identical outputs
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   controls that must not match, and a corrupted body

Bodies stay unlinked; call destinations are read from #115 and checked, not placed.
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


BASE = dict(lib="lib.rs", prog="wrappers.rs", units=16)
ALLOC = {"^malloc$": 0x6355830, "sdallocx$": 0x635de30, "12handle_error": 0x141e264}
SEQ = dict(BASE, va=0x5823210, symbol="17encode_to_vec_ref.*3Seq", callees=dict(ALLOC, **{
    "10varint_u64.*10SizeWriter": 0x5822b90, "4Item.*6encode.*10SizeWriter": 0x581dc30,
    "10varint_u64.*9VecWriter": 0x5822910, "4Item.*6encode.*9VecWriter": 0x581d360}))
OPT = dict(BASE, va=0x5823bc0, symbol="17encode_to_vec_ref.*3Opt", callees=dict(ALLOC, **{
    "4Blks.*6encode.*10SizeWriter": 0x5b57470, "4Blks.*6encode.*9VecWriter": 0x5b571f0,
    "do_reserve_and_handle": 0x5963a10}))
PAGE = dict(BASE, va=0x232baa0, prog="batch.rs", units=2, symbol="17encode_to_vec_val", callees=dict(ALLOC, **{
    "4Rows.*6encode.*10SizeWriter": 0x232d8b0, "5Batch.*6encode.*9VecWriter": 0x2787e80}))
WINDOWS = [PAGE, SEQ, OPT]
NEGATIVES = [
    ("sequence walked through &Vec instead of a slice", dict(SEQ, cfg=["neg"])),
    ("last field result forwarded instead of rewrapped", dict(OPT, cfg=["neg"])),
    ("batch wrapper built with 16 codegen units", dict(PAGE, units=16)),
    ("option wrapper against the sequence wrapper", dict(OPT, va=0x5823210)),
]

if __name__ == "__main__":
    fde_packet.main(__doc__, HERE, WINDOWS, NEGATIVES, build)
