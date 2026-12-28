"""Static RE-009 comparison of #115 executed-row glue and L1Map helpers used by owned abci bodies."""
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-round-outcome-map"))
import record as base
from record import ONE, ROOT, THIN, Target, compare, imports, mutations, operands, require, sha

PROBE = HERE / "probe"
CLOSURE = HERE.parent / "RE-009-node115-abci-closure/records.json"
# Registered abci bodies outside the closure: history record entry copy, owned group drain.
ABCI_CALLERS = (0x2754C70, 0x5B0D1A0)
ERROR_DROPS = (0x2308120, 0x5B1B250, 0x57E1600, 0x5630000, 0x2C94F00, 0x2931E00, 0x53DB290)
ROW_DROPS = (0x56374E0, 0x2C9B9D0)
WIDE_DROPS = (0x2C881E0, 0x18802E0, 0x1D990C0, 0x4854DA0)
MAP_DROPS = (0x246E590, 0x392E6B0, 0x5242A80)
NEXT_BACKS = (0x239A3D0, 0x514DC20)

# role: (probe, symbol token, compiled bytes, {destination: compiler symbol token}, expected copies)
ERR = {d: "Error$u20$as$u20$core..ops..drop..Drop" for d in ERROR_DROPS}
ROLES = {
    "batch_drop": ("rows", "drop_in_place$LT$rows..Batch$GT$17h", ERR, 4),
    "slot_drain_drop": ("rows", "vec..drain..Drain$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",
                        {**ERR, 0x57DDA70: "DropGuard$LT$core..option..Option$LT$rows..Error"}, 1),
    "row_drop": ("rows", "drop_in_place$LT$rows..Executed$GT$17h", ERR, 4),
    "row_result_drop": ("rows", "drop_in_place$LT$core..result..Result$LT$rows..Executed$C$rows..Error$GT$$GT$17h",
                        {**ERR, **{d: "drop_in_place$LT$rows..Executed$GT$17h" for d in ROW_DROPS}}, 2),
    "row_result_drop_inline": ("inline", "drop_in_place$LT$core..result..Result$LT$inline..Executed$C$inline..Error$GT$$GT$17h",
                               {**ERR, 0x22FC7F0: "Vec$LT$core..option..Option$LT$inline..Error"}, 1),
    "map_drop": ("rows", "drop_in_place$LT$rows..l1_map..L1Map$LT$$u5b$u8$u3b$$u20$20$u5d$$C$$u5b$u64$u3b$$u20$2$u5d$$GT$$GT$17h",
                 {d: "btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h" for d in MAP_DROPS}, 25),
    "map_next_back": ("rows", "for$u20$rows..l1_map..Iter$LT$K$C$V$GT$$GT$9next_back17h",
                      {d: "btree..map..Iter$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..double_ended..DoubleEndedIterator$GT$9next_back17h"
                       for d in NEXT_BACKS}, 4),
    "box_discard": ("rows", "4rows7discard17h", {d: "rows..Wide$u20$as$u20$core..ops..drop..Drop" for d in WIDE_DROPS}, 7),
}
TABLES = {0x56374E0: 0x928528, 0x2932490: 0x5FD974, 0x2C9B9D0: 0x60B6C4, 0x53DB880: 0x923BBC, 0x22F99B0: 0x5E9CD8}


def compile_probes(out, sources=PROBE):
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    base.build(sources / "rows.rs", out / "rows", THIN)
    base.build(sources / "inline.rs", out / "inline", ONE)


def table(obj, body_index, index, value, arms=13):
    """Jump table targets of a compiled function, as offsets into it."""
    got = {}
    for i, sec in enumerate(obj.secs):
        if sec["type"] == 4 and obj.links(i) == (obj.symtab, index):
            for pos, info, add in struct.iter_unpack("<QQq", obj.read(i)):
                _, _, _, to, at, _ = obj.symbols[info >> 32]
                require(info & 0xFFFFFFFF == 2 and to == body_index, "jump table target")
                got[pos - value] = at + add - (pos - value)
    require(sorted(got) == [4 * k for k in range(arms)], "jump table extent")
    return [got[4 * k] for k in range(arms)]


def section_of(obj, symbol):
    strings = obj.read(obj.links(obj.symtab)[0])
    found, = {idx for off, _, _, idx, _, size in obj.symbols
              if size and strings[off:strings.index(0, off)].decode() == symbol}
    return found


def bind(target, plt, glob, start, native, unit, callees):
    obj, symbol, _, fields = unit
    decoded = operands(target.disassemble(start, native), start, start + len(native))
    require(set(decoded) == {r["offset"] for r, _, _ in fields}, hex(start))
    links = []
    for r, ref, place in fields:
        inst, va = decoded[r["offset"]]
        row = dict(offset=r["offset"], kind=r["kind"], instruction=hex(inst.address), source_symbol=ref, effective_va=hex(va))
        if r["kind"] == 9 and va in base.GOT:
            dest, token = base.GOT[va]
            require(target.relative[va] == dest and token in ref, row)
            row["destination"] = hex(dest)
        elif r["kind"] == 9:
            require(ref in base.IMPORTED and glob[va] == ref, row)
            row["import"] = ref
        elif r["kind"] == 2:
            arms = table(obj, section_of(obj, symbol), *place)
            theirs = [va + d - start for d in struct.unpack("<13i", target.read(va, 52))]
            require(TABLES[start] == va and arms == theirs, (row, arms, theirs))
            row["jump_table"] = arms
        elif va in callees:
            require(callees[va] in ref, row)
        else:
            require(ref == "_Unwind_Resume" and plt[va] == ref, row)
        links.append(row)
    return links


def node_offsets(target, body):
    """B-tree node field offsets used by a function, from 0xb0 (eleven 16-byte values) up."""
    seen = set()
    for i in target.disassemble(0, body):
        seen |= {int(v, 16) for v in re.findall(r"\+ (0x[0-9a-f]+)\]", i.op_str)}
    return tuple(sorted(v for v in seen if 0xB0 <= v <= 0x1C8))


def qualifies(body, native, fields):
    return len(body) == len(native) and compare(body, native, [r for r, _, _ in fields])["relocation_qualified"]


def audit(out, write):
    target = Target()
    print("node #115", sha(target.data))
    plt, glob, found = imports(target), base.globs(target), base.callers(target)
    taken = set(target.relative.values())
    owned = {int(f["start"], 16) for f in json.loads(CLOSURE.read_text(encoding="utf-8"))["abci_src_fdes"]} | set(ABCI_CALLERS)
    _, entries = base.elf_index.unwind_index(target.data)
    bodies = {}
    for e in entries:
        body = target.body(e["start"])
        bodies.setdefault(len(body), []).append((e["start"], body))
    # The glue shows only the deque row size, so check the tree layout in the callees.
    layouts = {}
    for role, native_trees in (("map_drop", MAP_DROPS), ("map_next_back", NEXT_BACKS)):
        token = ROLES[role][2][native_trees[0]]
        ours = {node_offsets(target, b) for _, n, b, _ in base.functions(out / "rows", token) if "l1_map" not in n}
        theirs = {node_offsets(target, target.body(d)) for d in native_trees}
        require(len(ours) == 1 and ours == theirs, (role, ours, theirs))
        layouts[role] = [hex(v) for v in ours.pop()]
        print(role, "tree node offsets", layouts[role], "in the probe and in", [hex(d) for d in native_trees])
    blob, records = bytearray(), []
    for role, (source, token, callees, count) in ROLES.items():
        unit, = {u[2]: u for u in base.functions(out / source, token)}.values()
        _, symbol, body, fields = unit
        relocs = [r for r, _, _ in fields]
        at = len(blob)
        blob += body
        other = []
        for start, native in bodies[len(body)]:
            if not qualifies(body, native, fields):
                continue
            calls = [va for off, (_, va) in operands(target.disassemble(start, native), start, start + len(native)).items()
                     if native[off - 1] in (0xE8, 0xE9) or native[off - 2] == 0x0F]
            if any(va not in callees and plt.get(va) != "_Unwind_Resume" for va in calls):
                other.append(hex(start))
                continue
            mutations(target, start, body, native, relocs)
            links = bind(target, plt, glob, start, native, unit, callees)
            records.append(dict(
                role=role, probe=source, symbol=symbol, start=start, end=start + len(native),
                target_body_sha256=sha(native), source_offset=at, source_length=len(body), source_body_sha256=sha(body),
                relocations=relocs, links=links, comparison=compare(body, native, relocs),
                direct_callers=[hex(c) for c in sorted(found.get(start, ()))],
                called_by_abci_only=start not in taken and bool(found.get(start)) and found[start] <= owned))
            if records[-1]["called_by_abci_only"]:
                owned.add(start)
        mine = [r for r in records if r["role"] == role]
        require(len(mine) == count, (role, len(mine)))
        print(role, len(body), "bytes,", count, "copies,", len(relocs), "relocations bound in each; excluded", other)
        print("   ", " ".join(hex(r["start"]) + ("*" if r["called_by_abci_only"] else "") for r in mine))
    print(len(records), "bodies", sum(r["end"] - r["start"] for r in records), "bytes; * = every direct caller is an abci body")
    result = dict(target_sha256=sha(target.data), tree_node_offsets=layouts, records=records, controls=controls(out, target))
    for name, data in (("bodies.bin", bytes(blob)), ("compiled.json", (json.dumps(result, indent=1) + "\n").encode())):
        path = HERE / name
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(name, sha(data))


def controls(out, target):
    rows = []
    for label, file, old, new, role, start in (
            ("8-byte aligned error", "types.rs", "#[repr(C, align(16))]\npub struct Error {\n    code: Code,\n    rest: [u64; 12]",
             "#[repr(C)]\npub struct Error {\n    code: Code,\n    rest: [u64; 13]", "slot_drain_drop", 0x5820980),
            ("one code fewer", "types.rs", "V416, V417", "V416", "batch_drop", 0x2DE8030),
            ("24-byte map value", "rows.rs", "[u64; 2]>>", "[u64; 3]>>", "map_drop", 0x2779400),
            ("row arms D and M swapped", "types.rs", "D(Vec<u64>), E(Slot), F(Slot),\n    G, H, I, J, K, L, M(Vec<String>)",
             "D(Vec<String>), E(Slot), F(Slot),\n    G, H, I, J, K, L, M(Vec<u64>)", "row_drop", 0x56374E0)):
        folder = out / "control"
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir()
        for name in ("types.rs", "rows.rs", "inline.rs"):
            text = (PROBE / name).read_text(encoding="utf-8").replace("../../../../src", str(ROOT / "src"))
            if name == file:
                require(old in text, label)
                text = text.replace(old, new)
            (folder / name).write_text(text.replace("align_of::<Slot>() == 16", "true"), encoding="utf-8")
        base.build(folder / "rows.rs", folder / "rows", THIN)
        token = ROLES[role][1].replace("$u20$2$u5d$", "$u20$3$u5d$") if "map value" in label else ROLES[role][1]
        native = target.body(start)
        units = list(base.functions(folder / "rows", token))
        require(units, label)
        bytes_equal = any(qualifies(u[2], native, u[3]) for u in units)
        tables_equal = None
        if bytes_equal and role == "row_drop":
            u, = units
            place, = [p for r, _, p in u[3] if r["kind"] == 2]
            va = TABLES[start]
            tables_equal = table(u[0], section_of(u[0], u[1]), *place) == [
                va + d - start for d in struct.unpack("<13i", target.read(va, 52))]
        require(not bytes_equal or tables_equal is False, label)
        rows.append(dict(control=label, start=hex(start), native_bytes=len(native), body_bytes=sorted(len(u[2]) for u in units),
                         bytes_equal=bytes_equal, jump_table_equal=tables_equal))
        print("rejected", rows[-1])
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    dest = args.out.resolve()
    compile_probes(dest)
    audit(dest, args.write)
