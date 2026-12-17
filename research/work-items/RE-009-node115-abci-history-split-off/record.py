"""Static RE-009 comparison of #115 L1Map::split_off and the per-round drop glue of apply_block."""
import argparse
import importlib.util
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "conversions", HERE.parent / "RE-009-node115-abci-outcome-map-conversions/record.py")
conv = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(conv)
base, require = conv.base, conv.require

PROBE = HERE / "probe"
VEC_FROM_ITER = "SpecFromIter$LT$T$C$I$GT$$GT$9from_iter17h"
ROUND = "drop_in_place$LT$round..Round$LT$"
QUIET = "round..Quiet"
LOUD = "core..result..Result$LT$round..Row$C$alloc..string..String$GT$"

VEC = "drop_in_place$LT$alloc..vec..Vec$LT$round.."
LEFT, RIGHT = (VEC + "Opaque$LT$13_usize$C$%d_usize" % n for n in (2, 3))
LEFT8, RIGHT8 = (VEC + "At8$LT$round..Opaque$LT$12_usize$C$%d_usize" % n for n in (4, 5))


def opaque(*addresses):
    return {a: ("$LT$round..Opaque$LT$_$C$_$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",) for a in addresses}


conv.HERE, conv.PROBE = HERE, PROBE
conv.ROLES = {
    "split_off": ("split", ("18L1Map$LT$K$C$V$GT$9split_off17h",), (0x2DD1B80, 0x4DE5AD0)),
    "ring_partition_point": ("split", ("VecDeque$LT$T$C$A$GT$15partition_point17h",), (0x24C4720,)),
    "round_drop": ("round", (ROUND + QUIET,), (0x2DFA610, 0x2AB57F0)),
    "second_round_drop": ("round", (ROUND + LOUD,), (0x5A4DF00, 0x4F33990, 0x56366A0)),
}
conv.CODE = {
    0x1CD0EE0: ("LeafOrInternal$GT$$GT$9split_off17h",), 0x4CA3CA0: ("LeafOrInternal$GT$$GT$9split_off17h",),
    0x1CD02A0: ("17calc_split_length17h",), 0x4CA3A30: ("17calc_split_length17h",),
    0x57F2D30: ("15partition_point17h",),
    0x235C070: (VEC_FROM_ITER,), 0x5B74F20: (VEC_FROM_ITER,),
    0x2444FA0: ("10dying_next17h",), 0x51E06D0: ("10dying_next17h",),
    0x2DD7D70: ("drop_in_place$LT$split..L1Map$LT$u64$C$split..",), 0x4DE6DE0: ("drop_in_place$LT$split..L1Map$LT$u64$C$split..",),
    0x230F410: ("release_item",), 0x5B232A0: ("drop_in_place$LT$" + LOUD,), **opaque(0x2309B80, 0x5B1D0F0, 0x22FC4B0, 0x5B0D830),
    0x230C350: ("drop_in_place$LT$round..Executed$LT$round..Quiet",),
    0x5B1F750: ("drop_in_place$LT$round..Executed$LT$" + LOUD,),
    0x2DDEC90: (LEFT,), 0x2A9E330: (LEFT,), 0x2DE2BA0: (RIGHT,), 0x2AA1D80: (RIGHT,),
    0x5A41C80: (LEFT8,), 0x4F2EB40: (LEFT8,), 0x5626CE0: (LEFT8,), 0x5A44040: (RIGHT8,), 0x4F2F830: (RIGHT8,), 0x5629A60: (RIGHT8,),
}
conv.DIFFERS = {
    0x1CD0EE0: "compiled copy inlines another helper", 0x4CA3CA0: "compiled copy inlines another helper",
    0x2444FA0: "compiled copy is 958 bytes, not 938", 0x51E06D0: "compiled copy is 958 bytes, not 938",
    **{a: "opaque stand-in" for a in (0x2309B80, 0x5B1D0F0, 0x22FC4B0, 0x5B0D830)},
}


def rustc(out, sources=PROBE, only=("split", "round")):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    for name in only:
        base.build(sources / (name + ".rs"), out / name, base.THIN)


def controls(out, target):
    rows = []
    for label, name, old, new, role, start in (
            ("demotion below 31 rows", "split", "t.len() < 32", "t.len() < 31", "split_off", 0x2DD1B80),
            ("key kept in the lower half", "split", "k < key", "k <= key", "ring_partition_point", 0x24C4720),
            ("upper half not demoted", "split", "        tail.demote();\n", "", "split_off", 0x4DE5AD0),
            ("halves demoted in the other order", "split", "self.demote();\n        tail.demote();",
             "tail.demote();\n        self.demote();", "split_off", 0x4DE5AD0),
            ("rows dropped from offset 0", "round", "At8<T>(u64, T)", "At8<T>(T, u64)", "second_round_drop", 0x5A4DF00),
            ("outcome drop that may unwind", "round", 'pub extern "C" fn release_item', "pub fn release_item", "round_drop", 0x2DFA610)):
        folder = out / "control"
        shutil.rmtree(folder, ignore_errors=True)
        (folder / "probe").mkdir(parents=True)
        for path in sorted(PROBE.glob("*.rs")):
            text = path.read_text()
            if path.stem == name:
                require(old in text, label)
                text = text.replace(old, new)
            (folder / "probe" / path.name).write_text(text)
        rustc(folder / "out", folder / "probe", (name,))
        native = target.body(start)
        token = conv.ROLES[role][1][0]
        sizes = sorted(len(u[2]) for u in base.functions(folder / "out" / name, token))
        require(not any(conv.qualifies(u[2], native, u[3]) for u in base.functions(folder / "out" / name, "_ZN")), label)
        rows.append(dict(control=label, start=hex(start), native_bytes=len(native), body_bytes=sizes))
        print("rejected", rows[-1])
    return rows


def units(out, role):
    """Name the constants ThinLTO promoted: they are undefined in the function's object and defined in a sibling."""
    return [(*u[:3], [(r, ref, (ref, place[1]) if ref.startswith("anon.") and not place[0] else place) for r, ref, place in u[3]])
            for u in conv_units(out, role)]


def constant(obj, index, value, target, va):
    """Compare a constant by content, following a promoted one to the object that defines it. Never empty."""
    found = [(obj, index, value)]
    if isinstance(index, str):
        found = []
        for file in sorted((conv.OUT / "split").glob("*.o")):
            other = base.LocalData(file.read_bytes())
            names = other.read(other.links(other.symtab)[0])
            found += [(other, i, v + value) for o, _, _, i, v, _ in other.symbols
                      if 0 < i < len(other.secs) and names[o:names.index(0, o)].decode() == index]
    require(len(found) == 1, (hex(va), index))
    text = base.constant(*found[0], target, va)
    require(text, hex(va))
    return text


conv_units, conv.units = conv.units, units
conv.constant = constant
conv.controls = controls

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    dest = args.out.resolve()
    conv.OUT = dest
    rustc(dest)
    conv.audit(dest, args.write)
