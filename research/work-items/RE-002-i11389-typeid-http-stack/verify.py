"""Recompute the TypeIds of the h2, hyper, axum-core, native-tls, serde_json and tokio-util builds and find them in node #115.

Static read, no Rust needed. The hash and the first 40 units come from RE-002-i11389-typeid-lockfile-graph.
"""
import json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GRAPH = HERE.parent / "RE-002-i11389-typeid-lockfile-graph"
sys.path[:0] = [str(GRAPH), str(HERE.parent / "RE-002-node115-cargo-metadata-oracle")]
import cargo_metadata, target_ids, typeid  # noqa: E402


def compute(lines, types):
    values = cargo_metadata.evaluate(lines)
    return values, [typeid.type_id(t["crate"], values[t["unit"]], t).hex() for t in types]


def closure(lines, unit):
    deps = {}
    for r in lines:
        p = r.split("\t")
        if p[0] in deps:
            raise ValueError(f'duplicate unit row {p[0]}')
        deps[p[0]] = p[9].split(",")
    todo, seen = [unit], set()
    while todo:
        here = todo.pop()
        if here and here not in seen:
            seen.add(here)
            todo += deps[here]
    return seen


def changed(line, column):
    row = line.split("\t")
    if column == 2:
        parts = row[2].split(".")
        parts[2] = str(int(parts[2]) + 1)
        row[2] = ".".join(parts)
    else:
        row[3] = ",".join(sorted({*filter(None, row[3].split(",")), "zz-control"}))
    return "\t".join(row)


def main():
    own = (HERE / "units.tsv").read_text().splitlines()
    lines = (GRAPH / "units.tsv").read_text().splitlines() + own
    types = json.loads((HERE / "types.json").read_text())
    table = target_ids.constants(*target_ids.load())
    values, ids = compute(lines, types)
    ok = len({r.split("\t")[0] for r in lines}) == len(lines)
    for t, got in zip(types, ids):
        good = got == t["typeid"] and got in table
        ok &= good
        print(f"{t['crate']}::{t['path']} metadata={values[t['unit']]} typeid={got} "
              f"type_id_functions={len(table.get(got, []))} first={table.get(got, [3])[0] - 3:#x} equal={good}")
    # Control: another patch version, or one more feature, of any one unit must lose exactly the types that depend on it.
    reach = [closure(lines, t["unit"]) for t in types]
    names = [r.split("\t")[0] for r in lines]
    for column, what in ((2, "version"), (3, "feature")):
        bad = 0
        for i in range(len(lines) - len(own), len(lines)):
            after = compute(lines[:i] + [changed(lines[i], column)] + lines[i + 1:], types)[1]
            bad += sum((a != b) != (names[i] in r) for a, b, r in zip(ids, after, reach))
        ok &= not bad
        print(f"{what} control: {len(own)} units changed one at a time, wrong outcomes={bad}")
    bare = [r.split("\t")[0] for r in own if not any(r.split("\t")[0] in s for s in reach)]
    ok &= not bare
    print(f"{len(types)} constants, {len(own)} new units, units without a constant={len(bare)}")
    # The partial rows whose 64-bit immediates are one of these constants.
    rows = json.loads((HERE.parent / "RE-002-i11389-partial-rows-classified/classes.json").read_text())
    for row in rows:
        halves = {int(d.split()[1], 16) for d in row["differences"]} if row["class"] == "imm64-constant" else set()
        for t in types:
            if set(struct.unpack("<QQ", bytes.fromhex(t["typeid"]))) <= halves:
                print(f"partial row {row['start']} holds {t['crate']}::{t['path']}")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
