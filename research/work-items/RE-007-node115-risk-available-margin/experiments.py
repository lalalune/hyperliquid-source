"""Build experiments behind the 0x3beb980 extent-mismatch notes (RE-007-node115-risk-available-margin).

Builds variants of src/node115-risk-available-margin in temporary directories and prints the
STT_FUNC sizes of cross_summary, available_margin, margin_deficits and
initial_shortfall, whether the fold calls btree Iter::next,
and whether an available_externally Iter::next is emitted into the fold codegen unit. Also scans
the target fold for direct calls to 0x37c5ba0 and counts that function callers. Reads the
captured binary as data only and never runs it. Needs rustc 1.95.0, readelf and numpy.
"""
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import verify  # noqa: E402

CRATE = ROOT / verify.CRATE / "src"
BASE = ["rustc", "+1.95.0", "--crate-name", "probe", "--crate-type=lib", "--edition=2021",
        "-C", "opt-level=3", "-C", "overflow-checks=on", "-C", "codegen-units=16"]
LOOP = """    for (asset, pos) in s.positions.iter() {
        if !all && pos.mode != 0 {
            continue;
        }
"""
FILTER = "    for (asset, pos) in s.positions.iter().filter(|(_, p)| all || p.mode == 0) {\n"
FOREACH = "    s.positions.iter().filter(|(_, p)| all || p.mode == 0).for_each(|(asset, pos)| {\n"


def variant(name, am, flags, emit_ir=False):
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "src"
        src.mkdir()
        lib = (CRATE / "lib.rs").read_text().replace("../../clearinghouse/", str(ROOT / "src" / "clearinghouse") + "/")
        (src / "lib.rs").write_text(lib)
        (src / "am.rs").write_text(am)
        out = Path(tmp) / "o"
        out.mkdir()
        subprocess.run([*BASE, *flags, "--emit=obj", str(src / "lib.rs"), "--out-dir", str(out)], check=True)
        if emit_ir:
            ir = Path(tmp) / "ir"
            ir.mkdir()
            subprocess.run([*BASE, *flags, "-C", "no-prepopulate-passes", "--emit=llvm-ir", str(src / "lib.rs"),
                            "--out-dir", str(ir)], check=True)
        sizes, calls, avail, search = {}, False, False, False
        for obj in sorted(out.glob("*.o")):
            syms = subprocess.check_output(["readelf", "-Ws", str(obj)], text=True)
            for line in syms.splitlines():
                parts = line.split()
                if len(parts) > 7 and parts[3] == "FUNC" and parts[6] != "UND":
                    for key, mark in (("cross_summary", verify.FOLD_MARK), ("available_margin", verify.MARK),
                                      ("margin_deficits", verify.EXTENTS[1]["mark"]),
                                      ("initial_shortfall", verify.EXTENTS[2]["mark"])):
                        if mark in parts[7]:
                            sizes[key] = int(parts[2])
            rel = subprocess.check_output(["readelf", "-rW", str(obj)], text=True)
            for block in rel.split("Relocation section")[1:]:
                if verify.FOLD_MARK in block.splitlines()[0] and re.search(r"btree..map..Iter.*4next", block):
                    calls = True
                if verify.MARK in block.splitlines()[0] and re.search(r"btree.{1,3}search.*11search_tree", block):
                    search = True
        if emit_ir:
            for ll in sorted(ir.glob("*.ll")):
                text = ll.read_text()
                if "define" in text and re.search(r"define [^\n]*" + verify.FOLD_MARK, text):
                    avail = bool(re.search(r"define available_externally[^\n]*btree..map..Iter[^\n]*4next", text))
        print(f"{name}: available_margin btree search_tree call kept: {search}")
        print(f"{name}: cross_summary {sizes.get('cross_summary')} B, available_margin "
              f"{sizes.get('available_margin')} B, margin_deficits {sizes.get('margin_deficits')} B, initial_shortfall {sizes.get('initial_shortfall')} B, fold calls btree Iter::next: {calls}"
              + (f", available_externally Iter::next in fold CGU before optimisation: {avail}" if emit_ir else ""))


def target():
    import numpy as np
    t = verify.target_image()
    image, secs = t[0], t[1]
    text = secs[".text"]
    blob = np.frombuffer(image, dtype=np.uint8, count=text["size"], offset=text["offset"])
    pos = np.nonzero(blob[:-4] == 0xE8)[0]
    rel = (blob[pos + 1].astype(np.int64) | blob[pos + 2].astype(np.int64) << 8
           | blob[pos + 3].astype(np.int64) << 16 | blob[pos + 4].astype(np.int64) << 24)
    rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
    hits = [text["address"] + int(h) for h in pos[text["address"] + pos + 5 + rel == verify.BTREE_NEXT]]
    fdes = verify.eh_frame_records(image)[1]
    fde, = [r for r in fdes if r['start'] == verify.BTREE_NEXT]
    inside = [hex(h) for h in hits if verify.FOLD_START <= h < verify.FOLD_END]
    print(f"target: {verify.BTREE_NEXT:#x} FDE {fde['end'] - fde['start']} B, {len(hits)} e8 call sites, "
          f"inside fold {verify.FOLD_START:#x}: {inside}")
    print("target: e8 call sites to 0x37c5ba0 inside 0x3beb390..0x3beb700: " + str([hex(h) for h in hits if 0x3BEB390 <= h < 0x3BEB700]))
    print("target: e8 call sites to 0x37c5ba0 inside 0x3bebd70..0x3bec0f2: " + str([hex(h) for h in hits if 0x3BEBD70 <= h < 0x3BEC0F2]))


def main():
    am = (CRATE / "am.rs").read_text()
    if shutil.which("rustc") is None:
        raise SystemExit("rustc missing")
    assert LOOP in am
    variant("committed (cgu=16)", am, [], emit_ir=True)
    variant("cgu=256", am, ["-C", "codegen-units=256"])
    variant("-C lto=off", am, ["-C", "lto=off"])
    variant("filter loop", am.replace(LOOP, FILTER), [])
    fe = am.replace(LOOP, FOREACH).replace("        c.other = add_i(c.other, iso);\n    }\n    c",
                                            "        c.other = add_i(c.other, iso);\n    });\n    c")
    variant("for_each loop", fe, [])
    for lim in (58, 59):
        variant(f"import-instr-limit={lim}", am, ["-C", f"llvm-args=-import-instr-limit={lim}"])
    target()


if __name__ == "__main__":
    main()
