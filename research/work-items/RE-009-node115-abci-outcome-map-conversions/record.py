"""Static RE-009 comparison of the #115 round-outcome map conversions in both apply_block copies."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-round-outcome-map"))
import record as base
from record import ROOT, THIN, Target, compare, imports, mutations, operands, require, sha

PROBE = HERE / "probe"
APPLY_BLOCK = (0x2D23610, 0x5A04E40, 0x5A06600)
THREE = ["-Ccodegen-units=3", "-Clto=thin"]
PAIR = "$LP$u64$C$%s..Bundle$RP$"

# role: (probe, symbol tokens, #115 bodies)
ROLES = {
    "tree_rows": ("first", ("SpecFromIter$LT$T$C$I$GT$$GT$9from_iter17h", "CALLS:10dying_next17h"), (0x2372650,)),
    "ring_rows": ("first", ("SpecFromIter$LT$T$C$I$GT$$GT$9from_iter17h", "CALLS:VecDeque"), (0x23729F0,)),
    "dedup_iter_drop": ("first", ("drop_in_place$LT$alloc..collections..btree..dedup_sorted_iter..DedupSortedIter",), (0x1C5B790,)),
    "pair_drop": ("first", ("drop_in_place$LT$" + PAIR % "first" + "$GT$17h",), (0x2302B90, 0x5B13CB0, 0x1C55900)),
    "second_tree_rows": ("second", ("SpecFromIter$LT$T$C$I$GT$$GT$9from_iter17h", "CALLS:10dying_next17h"), (0x5B98A90,)),
    "second_ring_rows": ("second", ("SpecFromIter$LT$T$C$I$GT$$GT$9from_iter17h", "CALLS:VecDeque"), (0x5B759A0,)),
    "second_tree_from_ring": ("second", ("BTreeMap$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..collect..FromIterator",), (0x515F660,)),
    "second_bulk_push": ("second", ("$GT$9bulk_push17h",), (0x4D016B0,)),
    "second_dedup_next": ("second", ("dedup_sorted_iter..DedupSortedIter$LT$K$C$V$C$I$GT$$u20$as$u20$core..iter..traits..iterator..Iterator$GT$4next17h",), (0x4D5F920,)),
    "second_dedup_iter_drop": ("second", ("drop_in_place$LT$alloc..collections..btree..dedup_sorted_iter..DedupSortedIter",), (0x4C30D10,)),
    "second_peeked_drop": ("second", ("drop_in_place$LT$core..option..Option$LT$core..option..Option$LT$",), (0x4C2CD40,)),
    "second_ring_drop": ("second", ("VecDeque$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",), (0x5859480,)),
    "second_ring_slice_drop": ("second", ("drop..Dropper$LT$",), (0x57E0C40,)),
    "second_ring_search": ("second", ("VecDeque$LT$T$C$A$GT$16binary_search_by17h",), (0x57FB600,)),
    "second_tree_iter_drop": ("second", ("btree..map..IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",), (0x52545B0,)),
    "second_tree_guard_drop": ("second", ("drop..DropGuard$LT$u64$C$up..Bundle",), (0x51BFA60,)),
    "second_pair_into_iter_drop": ("second", ("vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",),
                                   (0x59D35B0, 0x59CE6E0)),
    "second_pair_vec_glue": ("second", ("drop_in_place$LT$alloc..vec..Vec$LT$" + PAIR % "up",), (0x5B161E0,)),
    "second_vec_drop": ("second", ("vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",), (0x5B4DAE0, 0x5B4F1C0)),
    "second_bundle_drop": ("second", ("drop_in_place$LT$up..Bundle$GT$17h",), (0x4DEC130, 0x4C2A570, 0x51B63E0)),
    "second_pair_drop": ("second", ("drop_in_place$LT$" + PAIR % "up" + "$GT$17h",), (0x594C730, 0x57DA4E0, 0x4C2AFC0, 0x594C7E0)),
    "second_insert": ("insert", ("18L1Map$LT$K$C$V$GT$6insert17h",), (0x4DD0010,)),
    "slot_vec_into_iter_drop": ("slots", ("vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",),
                                (0x2825A30, 0x59CE450)),
    "slot_vec_drop": ("slots", ("vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",), (0x2324D70, 0x5B4F0F0)),
}
# Destinations outside this packet: accepted compiler symbol tokens.
CODE = {
    0x2304840: ("drop_in_place$LT$alloc..vec..Vec$LT$" + PAIR % "first",),
    0x230F410: ("release_item",),
    0x231E050: ("21do_reserve_and_handle17h",), 0x5963A10: ("21do_reserve_and_handle17h",),
    0x244C950: ("10dying_next17h",), 0x51E62A0: ("10dying_next17h",),
    0x2481850: ("btree..map..IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",),
    0x24FEB30: ("VecDeque$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",),
    0x51BA060: ("drop_in_place$LT$alloc..vec..Vec$LT$" + PAIR % "up",),
    0x53EF8F0: ("smallsort25insertion_sort_shift_left17h",),
    0x5B17E20: ("drop_in_place$LT$alloc..collections..vec_deque..into_iter..IntoIter$LT$" + PAIR % "up",),
    0x57F8CD0: ("VecDeque$LT$T$C$A$GT$16binary_search_by17h",),
    0x57EA380: ("VecDeque$LT$T$C$A$GT$10insert_mut17h",),
    0x51EF230: ("btree..map..entry..VacantEntry$LT$K$C$V$C$A$GT$12insert_entry17h", "btree3map5entry28VacantEntry$LT$K$C$V$C$A$GT$12insert_entry17h"),
    0x5B232A0: ("drop_in_place$LT$core..result..Result$LT$up..Row$C$alloc..string..String$GT$$GT$17h", "release_item"),
    0x27760E0: ("drop_in_place$LT$alloc..vec..Vec$LT$core..option..Option$LT$slots..Error",),
    0x59471E0: ("drop_in_place$LT$alloc..vec..Vec$LT$core..option..Option$LT$slots..Error",),
    0x2308120: ("slots..Error$u20$as$u20$core..ops..drop..Drop",), 0x5B1B250: ("slots..Error$u20$as$u20$core..ops..drop..Drop",),
}
GOT = {**base.GOT, 0x64DF498: (0x141E264, "7raw_vec12handle_error"), 0x64DF770: (0x1680BD0, "6option13expect_failed")}
OUT_OF_BOUNDS, ENTRY_LOCATION = 0x9171A2, 0x649CC08
# Callees whose compiled body is a stand-in or is laid out differently, so only the symbol is bound.
DIFFERS = {
    0x230F410: "stand-in", 0x2308120: "stand-in", 0x5B1B250: "stand-in",
    0x231E050: "compiled copy differs", 0x51E62A0: "compiled copy differs",
    0x51EF230: "#115 keeps the leaf capacity assertion that the compiled copy folds",
}


def rustc(out, sources=PROBE, only=("first", "second", "insert", "slots")):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    subprocess.run([*base.BASE, "--crate-type=rlib", "--crate-name=up", "-o", out / "libup.rlib", sources / "up.rs"],
                   cwd=ROOT, check=True)
    extern = [*THIN, "--extern", "up=%s" % (out / "libup.rlib")]
    for name, flags in (("first", THREE), ("second", extern), ("insert", extern), ("slots", THIN)):
        if name in only:
            base.build(sources / (name + ".rs"), out / name, flags)


def units(out, role):
    """Distinct compiled bodies for a role. A CALLS: token must occur in a relocation symbol."""
    source, (token, *calls), _ = ROLES[role]
    return list({u[2]: u for u in base.functions(out / source, token)
                 if all(any(c[6:] in ref for _, ref, _ in u[3]) for c in calls)}.values())


def qualifies(body, native, fields):
    return len(body) == len(native) and compare(body, native, [r for r, _, _ in fields])["relocation_qualified"]


def stable(symbol):
    """Drop the ThinLTO promotion suffix, which depends on the checkout path."""
    return symbol.split(".llvm.")[0]


def bind(target, plt, glob, out, start, native, unit):
    _, _, _, fields = unit
    owner = {a: ROLES[r][1][0] for r in ROLES for a in ROLES[r][2]}
    decoded = operands(target.disassemble(start, native), start, start + len(native))
    require(set(decoded) == {r["offset"] for r, _, _ in fields}, hex(start))
    links = []
    for r, ref, place in fields:
        inst, va = decoded[r["offset"]]
        row = dict(offset=r["offset"], kind=r["kind"], instruction=hex(inst.address), source_symbol=stable(ref), effective_va=hex(va))
        if r["kind"] == 9 and va in GOT:
            dest, token = GOT[va]
            require(target.relative[va] == dest and token in ref, row)
            row["destination"] = hex(dest)
        elif r["kind"] == 9:
            require(ref in base.IMPORTED and glob[va] == ref, row)
            row["import"] = ref
        elif r["kind"] == 2:
            row["constant"] = constant(unit[0], *place, target, va)
        elif va in owner:
            require(owner[va] in ref, row)
        elif va in CODE:
            require(any(t in ref for t in CODE[va]), row)
        else:
            require(ref == "_Unwind_Resume" and plt[va] == ref, row)
        if va in owner or va in CODE:
            row["callee_body_equal"] = callee_equal(target, out, va, ref)
            require(row["callee_body_equal"] is not False or va in DIFFERS or ref == "release_item", row)
        links.append(row)
    # Masking hides which Location a site uses: #115 shares one, so the probe must as well.
    require(len({p for r, _, p in fields if decoded[r["offset"]][1] == ENTRY_LOCATION}) <= 1, "panic Location")
    return links


def constant(obj, index, value, target, va):
    """The panic text by content; the panic Location by the source file #115 names."""
    if va == OUT_OF_BOUNDS:
        text = obj.read(index)[value:value + 20]
        require(text == target.read(va, 20) == b"Out of bounds access", hex(va))
        return text.decode()
    if va != ENTRY_LOCATION:
        return base.constant(obj, index, value, target, va)
    require(obj.secs[index]["name"].startswith(".data.rel.ro"), hex(va))
    size, line, col = struct.unpack("<QII", target.read(va + 8, 16))
    path = target.read(target.relative[va], size).decode()
    require(path == "base/src/l1_map/entry.rs", path)
    return "#115 %s:%d:%d" % (path, line, col)


def callee_equal(target, out, va, symbol):
    """Compare the compiled callee itself with the #115 destination. None when the probe does not define it."""
    found = {u[2]: u for u in base.functions(out, symbol) if u[1] == symbol}
    if not found:
        return None
    return any(qualifies(u[2], target.body(va), u[3]) for u in found.values())


def controls(out, target):
    rows = []
    for label, file, changes, role, start in (
            ("24-byte bundle head", "up.rs", [("head: [u8; 32]", "head: [u8; 24]"), ("== 0x40", "== 0x38")], "second_bulk_push", 0x4D016B0),
            ("signed round key", "up.rs", [("u64, Bundle", "i64, Bundle")], "second_ring_search", 0x57FB600),
            ("no other vector type in the crate", "first.rs",
             [("    b(other_tree as fn(_) -> _);\n    b(other_words as fn(_) -> _);\n", "")], "tree_rows", 0x2372650),
            ("outcome drop that may unwind", "first.rs", [('pub extern "C" fn release_item', "pub fn release_item")], "tree_rows", 0x2372650),
            ("tree result live across the ring insert", "insert.rs",
             [("""        let (ring, tree) = match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                (Some((map, idx)), None)
            }
            Self::Large(e) => (None, Some(e.insert_entry(value))),
        };
        match (ring, tree) {
            (Some((map, idx)), _) => OccupiedEntry::Small { map, idx },
            (_, Some(e)) => OccupiedEntry::Large(e),
            _ => unreachable!(),
        }""", """        match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                OccupiedEntry::Small { map, idx }
            }
            Self::Large(e) => OccupiedEntry::Large(e.insert_entry(value)),
        }""")], "second_insert", 0x4DD0010),
            ("promotion at 63 rows", "insert.rs", [("rows.len() >= 64", "rows.len() >= 63")], "second_insert", 0x4DD0010),
            ("demotion below 31 rows", "insert.rs", [("t.len() < 32", "t.len() < 31")], "second_insert", 0x4DD0010),
            ("one code fewer", "types.rs", [("V416, V417", "V416")], "slot_vec_into_iter_drop", 0x2825A30)):
        folder = out / "control"
        shutil.rmtree(folder, ignore_errors=True)
        (folder / "probe").mkdir(parents=True)
        for path in sorted(PROBE.glob("*.rs")):
            text = path.read_text().replace("../../../../src", str(ROOT / "src"))
            if "i64" in changes[0][1]:
                text = text.replace("u64, Bundle", "i64, Bundle").replace("k: &u64", "k: &i64")
            elif path.name == file:
                for old, new in changes:
                    require(old in text, (label, old))
                    text = text.replace(old, new)
            (folder / "probe" / path.name).write_text(text)
        rustc(folder / "out", folder / "probe", (ROLES[role][0],))
        native = target.body(start)
        found = list(base.functions(folder / "out" / ROLES[role][0], ROLES[role][1][0]))
        # An empty list means the function was inlined into its caller, so look at every compiled body.
        every = base.functions(folder / "out" / ROLES[role][0], "_ZN")
        require(not any(qualifies(u[2], native, u[3]) for u in every), label)
        rows.append(dict(control=label, start=hex(start), native_bytes=len(native), body_bytes=sorted(len(u[2]) for u in found)))
        print("rejected", rows[-1])
    return rows


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    plt, glob, found = imports(target), base.globs(target), base.callers(target)
    taken = set(target.relative.values())
    blob, records = bytearray(), []
    for role, (source, _, starts) in ROLES.items():
        for start in starts:
            native = target.body(start)
            hits = [u for u in units(out, role) if qualifies(u[2], native, u[3])]
            require(len(hits) == 1, (role, hex(start), len(hits)))
            _, symbol, body, fields = hits[0]
            relocs = [r for r, _, _ in fields]
            comparison = compare(body, native, relocs)
            if relocs:
                mutations(target, start, body, native, relocs)
            links = bind(target, plt, glob, out / source, start, native, hits[0])
            at = blob.find(body)
            if at < 0:
                at = len(blob)
                blob += body
            owned = base.only_apply_block(found, taken, start)
            records.append(dict(
                role=role, probe=source, symbol=stable(symbol), start=start, end=start + len(native),
                target_body_sha256=sha(native), source_offset=at, source_length=len(body), source_body_sha256=sha(body),
                relocations=relocs, links=links, comparison=comparison,
                direct_callers=[hex(c) for c in sorted(found.get(start, ()))], only_apply_block=owned))
            print(role, hex(start), len(native), "%d/%d" % (comparison["equal_non_relocation_bytes"],
                  comparison["non_relocation_bytes"]), len(links), "bound", "apply_block only" if owned else "shared")
    print(len(records), "bodies", sum(r["end"] - r["start"] for r in records), "bytes")
    result = dict(target_sha256=sha(target.data), records=records, controls=controls(out, target))
    for name, data in (("bodies.bin", bytes(blob)), ("compiled.json", (json.dumps(result, indent=1, sort_keys=True) + "\n").encode())):
        path = HERE / name
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    dest = args.out.resolve()
    rustc(dest)
    audit(dest, args.write)
