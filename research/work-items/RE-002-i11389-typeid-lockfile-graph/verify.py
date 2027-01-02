"""Recompute the TypeIds of the proven crate graph and find them in node #115 (static read, no Rust needed)."""
import json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "RE-002-node115-cargo-metadata-oracle")]
import cargo_metadata, target_ids, typeid  # noqa: E402

ORACLE = HERE.parent / "RE-002-node115-cargo-metadata-oracle"
ROWS = HERE.parent / "RE-002-i11389-partial-rows-classified/classes.json"


def compute(lines, types):
    values = cargo_metadata.evaluate(lines)
    return values, [typeid.type_id(t["crate"], values[t["unit"]], t).hex() for t in types]


def closure(lines, unit):
    deps = {r.split("\t")[0]: r.split("\t")[9].split(",") for r in lines}
    todo, seen = [unit], set()
    while todo:
        here = todo.pop()
        if here and here not in seen:
            seen.add(here); todo += deps[here]
    return seen


def bump(line):
    row = line.split("\t")
    parts = row[2].split(".")
    if len(parts) != 3:
        raise ValueError(f"expected three-part version, got {row[2]}")
    parts[2] = str(int(parts[2]) + 1); row[2] = ".".join(parts)
    return "\t".join(row)


def vtables(data, sections, functions):
    """type_id function -> [(vtable, size, align)] for `dyn Any`-shaped tables (drop, size, align, type_id)."""
    base, off, size = sections[".rela.dyn"]
    slots, wanted = {}, set(functions)
    for at, info, addend in struct.iter_unpack("<QQq", data[off:off + size]):
        if info == 8 and addend in wanted:
            slots.setdefault(addend, []).append(at - 24)
    out = {}
    for fn, tables in slots.items():
        for table in tables:
            for va, fo, length in sections.values():
                if va and va <= table and table + 24 <= va + length:
                    size, align = struct.unpack_from("<QQ", data, fo + table - va + 8)
                    if align in (1, 2, 4, 8, 16) and size < 1 << 20:
                        out.setdefault(fn, set()).add((table, size, align))
    return {fn: sorted(v) for fn, v in out.items()}


def main():
    lines = (HERE / "units.tsv").read_text().splitlines()
    types = json.loads((HERE / "types.json").read_text())
    data, sections = target_ids.load()
    table = target_ids.constants(data, sections)
    starts = {k: [a - 3 for a in v] for k, v in table.items()}
    ok = True
    # The definition hash itself, against the three constants another packet rebuilt with rustc.
    old = cargo_metadata.evaluate((ORACLE / "node-units.tsv").read_text().splitlines())
    for unit, crate, item in json.loads((HERE / "calibration.json").read_text()):
        good = typeid.type_id(crate, old[unit], item).hex() == item["typeid"] and item["typeid"] in table
        ok &= good; print(f"calibration {crate}::{item['path']} equal={good}")
    values, ids = compute(lines, types)
    for t, got in zip(types, ids):
        good = got == t["typeid"] and got in table
        ok &= good
        print(f"{t['crate']}::{t['path']} metadata={values[t['unit']]} typeid={got} "
              f"type_id_functions={len(starts.get(got, []))} first={starts.get(got, [0])[0]:#x} equal={good}")
    # Control: another patch version of any one unit must lose exactly the types that depend on it.
    names = [r.split("\t")[0] for r in lines]
    bad = 0
    for i, name in enumerate(names):
        changed = compute(lines[:i] + [bump(lines[i])] + lines[i + 1:], types)[1]
        for t, before, after in zip(types, ids, changed):
            bad += (before != after) != (name in closure(lines, t["unit"]))
    unused = [n for n in names if not any(n in closure(lines, t["unit"]) for t in types)]
    ok &= not bad and not unused
    print(f"version control: {len(names)} units changed one at a time, wrong outcomes={bad}, units without a constant={len(unused)}")
    # The immediates of the partial vendored-crates rows, paired back into TypeIds.
    tables, found = vtables(data, sections, [a for v in starts.values() for a in v]), []
    for row in json.loads(ROWS.read_text()):
        if row["class"] != "imm64-constant":
            continue
        halves = sorted({int(d.split()[1], 16) for d in row["differences"]})
        for low in halves:
            for high in halves:
                key = struct.pack("<QQ", low, high).hex()
                if key in table:
                    found.append([row["start"], key, hex(starts[key][0]),
                                  [[hex(a), s, al] for a, s, al in tables.get(starts[key][0], [])]])
        if not any(f[0] == row["start"] for f in found):
            found.append([row["start"], None, None, []])
    if "--write" in sys.argv:
        (HERE / "partial-row-typeids.json").write_text("[\n" + ",\n".join(map(json.dumps, found)) + "\n]\n")
    same = found == json.loads((HERE / "partial-row-typeids.json").read_text())
    ok &= same
    print(f"partial rows: {len({f[0] for f in found})} rows, {len({f[0] for f in found if f[1]})} with a pair that a "
          f"type_id function returns, record equal={same}")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
