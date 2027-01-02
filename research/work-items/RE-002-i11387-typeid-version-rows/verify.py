"""Recompute the TypeIds of the proven crate builds and find them in node #115 (static read, no Rust needed)."""
import argparse, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORACLE = HERE.parent / "RE-002-node115-cargo-metadata-oracle"
GRAPH = HERE.parent / "RE-002-i11389-typeid-lockfile-graph"
HTTP = HERE.parent / "RE-002-i11389-typeid-http-stack"
sys.path[:0] = [str(HERE), str(GRAPH), str(ORACLE)]
import cargo_metadata, generic, target_ids, typeid  # noqa: E402


def lines():
    """All proven units: the two earlier packets, units.tsv, the HTTP packet, then units-w2.tsv, which builds on it."""
    out, seen = [], {}
    for path in (ORACLE / "node-units.tsv", GRAPH / "units.tsv", HERE / "units.tsv"):
        for line in path.read_text().splitlines():
            uid = line.split("\t")[0]
            if uid in seen:
                if seen[uid] != line:
                    raise SystemExit(f"unit {uid} differs between packets")
                continue
            seen[uid] = line
            out.append(line)
    # The HTTP packet repeats units of this one, some under another id. Equal metadata is the same build.
    theirs = [line.split("\t") for line in (HTTP / "units.tsv").read_text().splitlines()]
    base = [line for path in (ORACLE / "node-units.tsv", GRAPH / "units.tsv") for line in path.read_text().splitlines()]
    values = cargo_metadata.evaluate(base + ["\t".join(f) for f in theirs])
    same = {v: uid for uid, v in cargo_metadata.evaluate(out).items()}
    for f in theirs:
        if values[f[0]] in same:
            continue
        if f[0] in seen:
            raise SystemExit(f"unit {f[0]} differs between packets")
        f[9] = ",".join(same.get(values[d], d) for d in f[9].split(",") if d)
        out.append("\t".join(f))
    return out + (HERE / "units-w2.tsv").read_text().splitlines()


def evaluate(rows):
    """cargo_metadata.evaluate, plus path dependencies: version `0.14.16@z_forks/hyper-fork` is a crate below the workspace root."""
    values = {}
    for line in rows:
        uid, crate, version, feats, profile, mode, lto, kind, target, deps = line.split("\t")
        version, _, path = version.partition("@")
        text = cargo_metadata.prefix(crate, version, [f for f in feats.split(",") if f], profile, mode, lto, kind, target)
        if path:   # cargo hashes source kind 1 and the path instead of kind 2 and the registry URL
            registry = b"\x02" + cargo_metadata._s(cargo_metadata.URL)
            if text.count(registry) != 1:
                raise SystemExit("package source not found in the hashed text")
            text = text.replace(registry, b"\x01" + cargo_metadata._s(path))
        deps = sorted(values[d] for d in deps.split(",") if d)
        low, high = cargo_metadata.sip13_128(text + b"".join(map(cargo_metadata._n, [len(deps), *deps])))
        values[uid] = (low * 3 + high) & cargo_metadata.MASK
    return {k: f"{v:016x}" for k, v in values.items()}


def types():
    """The definitions of the four packets in one list. `wraps` names the type argument of anyhow's ErrorImpl."""
    old = [{"unit": unit, "crate": crate, "source": ORACLE.name, **item}
           for unit, crate, item in json.loads((GRAPH / "calibration.json").read_text())]
    mid = [{"source": GRAPH.name, **t} for t in json.loads((GRAPH / "types.json").read_text())]
    return old + mid + [{"source": p.parent.name, **t} for p in (HERE / "types.json", HTTP / "types.json", HERE / "types-w2.json")
                        for t in json.loads(p.read_text())]


def compute(rows, defs):
    """-> metadata per unit, TypeId per definition."""
    values, prints, out = evaluate(rows), {}, []
    for t in defs:
        args = [prints[t["wraps"]]] if "wraps" in t else [generic.ERASED] * t.get("lifetimes", 0)
        prints[f"{t['crate']}::{t['path']}"] = generic.fingerprint(t["crate"], values[t["unit"]], t, args)
        out.append(generic.type_id(t["crate"], values[t["unit"]], t, args).hex())
    return values, out


def closure(rows, units):
    deps = {}
    for r in rows:
        f = r.split("\t")
        if f[0] in deps:
            raise ValueError(f"duplicate unit row: {f[0]}")
        deps[f[0]] = f[9].split(",")
    todo, seen = list(units), set()
    while todo:
        here = todo.pop()
        if here and here not in seen:
            seen.add(here)
            todo += deps[here]
    return seen


def roots(t, defs):
    """Units a constant depends on: the crate of the type and the crate of its type argument."""
    inner = [d["unit"] for d in defs if f"{d['crate']}::{d['path']}" == t.get("wraps")]
    return [t["unit"], *inner]


def name(t):
    return f"{t['crate']}::{t['path']}" + (f"<{t['wraps']}>" if "wraps" in t else "")


def table_rows(rows, defs, functions, directories):
    """z_vendor directory -> the build that the constants fix (only normal library units built for the node)."""
    values, out = evaluate(rows), {}
    covers = [(t, closure(rows, roots(t, defs))) for t in defs]
    for line in rows:
        uid, crate, version, feats, profile, mode, _, kind, _, _ = line.split("\t")
        if mode != "build" or kind != "lib" or profile != "rel" or "@" in version:
            continue
        labelled = f"{crate}-{version}"
        where = labelled if labelled in directories else crate if crate in directories else None
        if where is None:
            continue
        if where in out:
            raise SystemExit(f"two proven builds for {where}")
        hits = sorted((name(t), t["typeid"], functions[t["typeid"]]) for t, c in covers if uid in c)
        if not hits:
            raise SystemExit(f"{where}: no constant covers it")
        out[where] = {"version": version, "features": [f for f in feats.split(",") if f], "metadata": values[uid],
                      "constants": len(hits), "example": {"type": hits[0][0], "typeid": hits[0][1], "function": hits[0][2]}}
    return dict(sorted(out.items()))


def proven(directories):
    """The rows for another packet. Every constant is recomputed and looked up in #115 first."""
    rows, defs = lines(), types()
    found = target_ids.constants(*target_ids.load())
    ids = compute(rows, defs)[1]
    if any(got != t["typeid"] or got not in found for t, got in zip(defs, ids)):
        raise SystemExit("a recorded TypeId is not reproduced")
    return table_rows(rows, defs, {k: hex(v[0] - 3) for k, v in found.items()}, directories)


def changed(line, column):
    row = line.split("\t")
    if column == 2:
        head, patch, tail = re.fullmatch(r"(\d+\.\d+\.)(\d+)(.*)", row[2]).groups()
        row[2] = f"{head}{int(patch) + 1}{tail}"
    else:
        row[3] = ",".join(sorted({*filter(None, row[3].split(",")), "zz-control"}))
    return "\t".join(row)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="rewrite proven-rows.json")
    args = ap.parse_args()
    rows, defs, ok = lines(), types(), True
    data, sections = target_ids.load()
    found = target_ids.constants(data, sections)
    functions = {k: hex(v[0] - 3) for k, v in found.items()}
    for t in defs:   # the extended hash must agree with the published one on plain types
        if not ({"wraps", "lifetimes", "repr", "fields_non_exhaustive"} & set(t)):
            ok &= generic.type_id(t["crate"], "0" * 16, t) == typeid.type_id(t["crate"], "0" * 16, t)
    print(f"hash module equal to typeid.py on plain types: {ok}")
    known = json.loads((HERE / "calibration.json").read_text())   # printed by rustc 1.95.0, see search/calibration.rs
    seen = {}
    for item in known["types"]:
        inner = [generic.ERASED] * item.get("lifetimes", 0) + [seen.get("Probe")] * item["arguments"]
        seen[item["path"]] = generic.fingerprint(known["crate"], known["metadata"], item, inner)
        ok &= generic.type_id(known["crate"], known["metadata"], item, inner).hex() == item["typeid"]
    print(f"calibration types with arguments, lifetimes and repr equal to rustc 1.95.0: {ok}")
    ok &= evaluate(rows[:100]) == cargo_metadata.evaluate(rows[:100])
    for name_, version, feats, deps, want in known["path_packages"]:   # printed by cargo 1.95.0 for path dependencies
        inner = [("dep\tinn\t1.2.3@z_forks/in\t\trel\tbuild\tbc\tlib\tinn\t")] if deps else []
        ok &= list(evaluate(inner + [f"x\t{name_}\t{version}\t{feats}\trel\tbuild\tbc\tlib\t{name_}\t{deps}"]).values())[-1] == want
    print(f"path dependencies equal to cargo 1.95.0: {ok}")
    values, ids = compute(rows, defs)
    for t, got in zip(defs, ids):
        good = got == t["typeid"] and got in found
        ok &= good
        if t["source"] == HERE.name:
            print(f"{name(t)} metadata={values[t['unit']]} typeid={got} type_id_functions={len(found.get(got, []))} "
                  f"first={functions.get(got)} equal={good}")
    reach = [closure(rows, roots(t, defs)) for t in defs]
    for column, what in ((2, "version"), (3, "feature")):
        bad = 0
        for i, line in enumerate(rows):
            after = compute(rows[:i] + [changed(line, column)] + rows[i + 1:], defs)[1]
            uid = line.split("\t")[0]
            bad += sum((a != b) != (uid in r) for a, b, r in zip(ids, after, reach))
        ok &= not bad
        print(f"{what} control: {len(rows)} units changed one at a time, wrong outcomes={bad}")
    bare = [r.split("\t")[0] for r in rows if not any(r.split("\t")[0] in s for s in reach)]
    ok &= not bare
    print(f"{len(defs)} constants, {len(rows)} units, units without a constant={len(bare)}")
    directories = {r["directory"] for r in json.loads(
        (HERE.parent / "RE-002-i11387-crate-version-table/table.json").read_text())["rows"]}
    result = json.dumps(table_rows(rows, defs, functions, directories), indent=1) + "\n"
    if args.write:
        (HERE / "proven-rows.json").write_text(result)
    same = result == (HERE / "proven-rows.json").read_text()
    ok &= same
    print(f"z_vendor directories with a proven build: {len(json.loads(result))} of {len(directories)}, record equal={same}")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
