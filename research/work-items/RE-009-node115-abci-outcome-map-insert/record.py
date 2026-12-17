"""Static RE-009 comparison of the #115 tree insertion behind the round-outcome map."""
import argparse
import importlib.util
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[2] / "research/work-items"
SPEC = importlib.util.spec_from_file_location("conversions", ITEMS / "RE-009-node115-abci-outcome-map-conversions/record.py")
conv = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(conv)
base, require = conv.base, conv.require

PROBE = HERE / "probe"
ENTRY = "btree3map5entry28VacantEntry$LT$K$C$V$C$A$GT$12insert_entry17h"
RECURSE = "$GT$16insert_recursing17h"
BUNDLE, PAIR = "drop_in_place$LT$%s..Bundle$GT$17h", "drop_in_place$LT$$LP$u64$C$%s..Bundle$RP$$GT$17h"

conv.HERE, conv.PROBE = HERE, PROBE
conv.ROLES = {
    "insert_entry": ("first", (ENTRY,), (0x26DDC70,)),
    "insert_recursing": ("first", (RECURSE,), (0x1CA1B90,)),
    "bundle_vec_drop": ("first", ("drop_in_place$LT$alloc..vec..Vec$LT$first..Bundle$GT$$GT$17h",), (0x5B14E00,)),
    "second_insert_entry": ("second", (ENTRY,), (0x51EF230,)),
    "second_insert_recursing": ("second", (RECURSE,), (0x4C71540,)),
}
conv.CODE = {
    **{a: (BUNDLE % "first",) for a in (0x1C54F90, 0x26AB2B0)}, 0x1C55900: (PAIR % "first",),
    **{a: (BUNDLE % "second",) for a in (0x4C2A570, 0x51B63E0)}, 0x4C2AFC0: (PAIR % "second",),
    0x5B232A0: ("release_item",),
}
conv.DIFFERS = {}
conv.GOT = {**conv.GOT, 0x64DF570: (0x16817E0, "16slice_index_fail")}


def rustc(out, sources=PROBE, only=("first", "second")):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    for name in only:
        base.build(sources / (name + ".rs"), out / name, base.THIN)


def units(out, role):
    """Name the constants ThinLTO promoted: they are undefined in the function's object and defined in a sibling."""
    return [(*u[:3], [(r, ref, (ref, place[1]) if ref.startswith("anon.") and not place[0] else place) for r, ref, place in u[3]])
            for u in conv_units(out, role)]


def constant(obj, index, value, target, va):
    """Compare a constant by content, following a promoted one to the object that defines it. Never empty."""
    found = [(obj, index, value)]
    if isinstance(index, str):
        found = []
        for file in sorted(p for name in ("first", "second") for p in (conv.OUT / name).glob("*.o")):
            other = base.LocalData(file.read_bytes())
            names = other.read(other.links(other.symtab)[0])
            found += [(other, i, v + value) for o, _, _, i, v, _ in other.symbols
                      if 0 < i < len(other.secs) and names[o:names.index(0, o)].decode() == index]
    require(len(found) == 1, (hex(va), index))
    text = base.constant(*found[0], target, va)
    require(text, hex(va))
    return text


def controls(out, target):
    rows = []
    for label, name, edits, role, start in (
            ("allocator named malloc", "alloc", [("_rjem_malloc(", "malloc(")], "insert_entry", 0x26DDC70),
            ("allocator named malloc, recursion", "alloc", [("_rjem_malloc(", "malloc(")], "insert_recursing", 0x1CA1B90),
            ("24-byte bundle head", "first", [("head: [u8; 32]", "head: [u8; 24]")], "insert_recursing", 0x1CA1B90),
            ("item drop that may unwind", "first", [('pub extern "C" fn', "pub fn")], "insert_recursing", 0x1CA1B90),
            ("16-byte key", "second", [("<u64, Bundle>", "<[u64; 2], Bundle>")], "second_insert_recursing", 0x4C71540),
            ("item drop that cannot unwind", "first", [], "second_insert_recursing", 0x4C71540)):
        source = "first" if not edits else conv.ROLES[role][0]
        folder = out / "control"
        shutil.rmtree(folder, ignore_errors=True)
        (folder / "probe").mkdir(parents=True)
        for path in sorted(PROBE.glob("*.rs")):
            text = path.read_text()
            for old, new in edits if path.stem == name else ():
                require(old in text, label)
                text = text.replace(old, new)
            (folder / "probe" / path.name).write_text(text)
        rustc(folder / "out", folder / "probe", (source,))
        native = target.body(start)
        sizes = sorted({len(u[2]) for u in base.functions(folder / "out" / source, conv.ROLES[role][1][0])})
        require(sizes, label)
        require(not any(conv.qualifies(u[2], native, u[3]) for u in base.functions(folder / "out" / source, "_ZN")), label)
        rows.append(dict(control=label, start=hex(start), native_bytes=len(native), body_bytes=sizes))
        print("rejected", rows[-1])
    return rows


conv_units, conv.units = conv.units, units
conv.constant = constant
conv.controls = controls

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    conv.OUT = args.out.resolve()
    rustc(conv.OUT)
    conv.audit(conv.OUT, args.write)
