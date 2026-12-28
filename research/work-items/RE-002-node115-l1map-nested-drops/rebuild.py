"""Rebuild nested L1Map and tuple destruction paths for Linux x86-64 node #115."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECURSION = HERE.parent / "RE-002-node115-l1map-recursion"
WAVE = HERE.parent / "RE-002-node115-wave20-mono-link"
TREE = runpy.run_path(str(RECURSION / "rebuild.py"))
PAIR, PREV, NAME, only, require, sha, read_va, relocate = (
    TREE[k] for k in ("PAIR", "PREV", "NAME", "only", "require", "sha", "read_va", "relocate"))
FILES = ("unlinked.bin", "placed.bin", "comparison.json")


def build(out):
    manifest = NAME["HERE"] / "Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", manifest, "--locked",
                    "--offline", "--release", "--target-dir", out, "-p", "tikv-jemallocator"],
                   cwd=ROOT, check=True)
    deps = out / "release/deps"
    jem = only(deps.glob("libtikv_jemallocator-*.rlib"))
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3",
                    "-Crelocation-model=pic", "--out-dir", out, "-Csave-temps",
                    "-Ccodegen-units=2", "-Coverflow-checks=off", "-Clto=thin",
                    "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jem}",
                    HERE.relative_to(ROOT) / "probe.rs"], cwd=ROOT, check=True)


def definitions(out):
    """Start at map drop glue and follow the actual object references."""
    symbols = defaultdict(list)
    for path in sorted(out.glob("probe.probe.*.rcgu.o")):
        obj = NAME["Object"](path.read_bytes())
        for sym in obj.syms:
            if sym[1] == 2 and sym[2] and sym[4]:
                label = sym[0].split(".llvm.")[0]
                symbols[label].append((obj, sym))
    wanted = [k for k in symbols if "drop_in_place" in k and "..L1Map$LT$" in k]
    require(len(wanted) == 12, "six standalone and six tuple definitions")
    retained = {}
    while wanted:
        label = wanted.pop()
        if label in retained:
            continue
        aliases = symbols[label]
        obj, sym = aliases[0]
        code, fields = obj.symbol_bytes(sym), PAIR["helper_fields"](obj, sym)
        for owner, alias in aliases:
            require(alias[3] == 0 and code == owner.symbol_bytes(alias) == owner.section(alias[2])
                    and fields == PAIR["helper_fields"](owner, alias), "whole compiler section and aliases")
        retained[label] = aliases, code, fields
        wanted.extend(f["symbol"] for f in fields if f["kind"] == 4 and f["symbol"] != "_Unwind_Resume")
    require(len(retained) == 22, "closed drop graph")
    return retained


def candidates(defs, frames, body):
    """Compare only non-operand bytes to find candidate addresses for each symbol."""
    lengths = defaultdict(list)
    for a, frame in frames.items():
        lengths[frame["end"] - a].append(a)
    found = {}
    owners = set()
    for label, (_, raw, fields) in sorted(defs.items()):
        matches = []
        for a in sorted(lengths[len(raw)]):
            code = bytearray(body(a))
            for f in fields:
                p = f["offset"]
                code[p:p+4] = bytes(4)
            if bytes(code) == raw:
                require(a not in owners, "ambiguous source layout")
                owners.add(a)
                matches.append(a)
        require(matches, label)
        found[label] = matches
    return found


def call_edges(image, body):
    """Read the caller operands separately, only to identify the original paths."""
    parent = json.loads((RECURSION / "comparison.json").read_bytes())
    require(parent["target_sha256"] == sha(image), "parent identity")
    callers = {r["target"]: r["sites"] for r in parent["callers"]}
    roots = json.loads((TREE["PARENT"] / "linked-comparison.json").read_bytes())
    require(roots["target_sha256"] == sha(image), "entry identity")
    edges = TREE["incoming"](image, roots)
    paths = []
    for q in parent["records"]:
        a = q["start"]
        code = body(a)
        require(sha(code) == q["target_sha256"], "recursive insertion")
        sites = [s for s in callers[a] if "value_drop" in s]
        if not sites:
            continue
        site = only(sites)
        require(site in edges[a], "entry and cleanup targets")
        fields = [f for f in q["fields"] + q["relocations"] if "drop_in_place" in f["symbol"]]
        require(all(f["kind"] == 4 and code[f["offset"]-1] == 0xe8 for f in fields), "drop calls")
        values = {TREE["address"](code, a, f) for f in fields if "$LP$" not in f["symbol"]}
        tuples = {TREE["address"](code, a, f) for f in fields if "$LP$" in f["symbol"]}
        require(values == {site["value_drop"]}, "local value")
        paths.append(dict(recursion=a, entry=site["start"], local=only(values),
                          outer=site["outer_drop"], pair=only(tuples)))
    require(len(paths) == 14, "nested paths")
    return paths


def closest(start, matches):
    distance = min(abs(start - v) for v in matches)
    return only(v for v in matches if abs(start - v) == distance)


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115 digest")
    sections = {s["name"]: s for s in PREV["sections"](image)}
    frames = {f["start"]: f for f in PREV["fde_extents"](image)[1] if f["section"] == ".text"}
    links = PREV["relative_relocations"](image)
    _, _, anchors = PAIR["ENTRIES"]["anchors"](image, frames, links, sections)
    old = json.loads((WAVE / "linked-comparison.json").read_bytes())
    require(old["target_sha256"] == sha(image), "iterator identity")
    iters = {int(r["id"].rsplit("-", 1)[1], 16): r for r in old["records"] if "dying_next" in r["source_symbol"]}

    def body(a):
        return read_va(image, a, frames[a]["end"] - a)

    defs = definitions(out)
    found = candidates(defs, frames, body)
    print("Source definitions", len(defs), "candidate FDEs", sum(map(len, found.values())), flush=True)
    fields_by_name = {}
    for label, (aliases, raw, fields) in sorted(defs.items()):
        obj, sym = aliases[0]
        fields_by_name[label] = []
        for f, (_, _, _, ref) in zip(fields, obj.rels(sym[2]), strict=True):
            item = dict(f)
            if f["kind"] == 2:
                raw_loc, path = TREE["data_payload"](obj, ref)
                require(path.endswith(b"/btree/navigate.rs"), "iterator location")
                item.update(path=path.decode(), metadata=raw_loc[8:].hex())
            elif f["kind"] == 9:
                slot = only(v for k, v in anchors["got"].items() if k in f["symbol"])
                item.update(destination=slot["slot"], target=slot["destination"])
            elif f["symbol"] == "_Unwind_Resume":
                item.update(destination=anchors["plt"])
            else:
                require(f["kind"] == 4 and f["symbol"] in defs, "internal call")
            fields_by_name[label].append(item)

    original, placed = bytearray(), bytearray()
    records, rejected, iterators = [], [], []
    controls = 0
    nearest_failures = []
    for label, starts in sorted(found.items()):
        aliases, raw, _ = defs[label]
        for a in starts:
            fields = []
            group = None
            for f in fields_by_name[label]:
                if f["kind"] == 2:
                    old_rec = iters[a]
                    require(old_rec["mode"] == "witness" and len(old_rec["witnesses"]) >= 2
                            and old_rec["source_sha256"] == sha(raw), "prior independent iterator")
                    path = f["path"].encode()
                    dest = only(v for v in old_rec["locations"] if read_va(image, v+8, 16).hex() == f["metadata"])
                    require(read_va(image, links[dest], len(path)) == path, "iterator filename")
                elif "destination" in f:
                    dest = f["destination"]
                else:
                    options = found[f["symbol"]]
                    dest = closest(a, options)
                    if len(raw) in (297, 298):
                        # The tree iterator and slice glue occur once in each
                        # of three groups. Choose the group once, by the tree
                        # arm, then use the same rank on the deque arm.
                        require(len(options) == 3, "three callback groups")
                        if group is None:
                            require("IntoIter" in f["symbol"], "iterator first")
                            group = options.index(dest)
                        else:
                            require("u5b" in f["symbol"], "slice cleanup")
                            f = dict(f, nearest=dest)
                            dest = options[group]
                fields.append(dict(f, destination=dest))
            # All destinations are fixed before reading the candidate's call operands.
            linked = relocate(raw, a, fields)
            actual = body(a)
            profiles = [PAIR["profile"](image, frames[a], obj, sym, links) for obj, sym in aliases]
            frame = profiles[0]
            rec = dict(start=a, end=a+len(raw), symbol=label, fields=fields,
                       source_offset=len(original), compiler_sha256=sha(raw),
                       source_body_sha256=sha(linked), target_sha256=sha(actual),
                       before_equal=sum(x == y for x, y in zip(raw, actual, strict=True)),
                       unwind=frame, other_definitions=profiles[1:])
            original.extend(raw)
            placed.extend(linked)
            if any(f.get("nearest", f["destination"]) != f["destination"] for f in fields):
                trial = relocate(raw, a, [dict(f, destination=f.get("nearest", f["destination"])) for f in fields])
                require(trial != actual, "nearest-only hypothesis")
                nearest_failures.append(dict(start=a, trial=trial.hex()))
            if "dying_next" in label:
                require(actual == linked and iters[a]["sha256"] == sha(linked), "iterator")
                iterators.append(rec)
                continue
            if linked != actual:
                rec["differences"] = [p for p, (x, y) in enumerate(zip(linked, actual)) if x != y]
                rejected.append(rec)
                continue
            for f in fields:
                changed = [dict(g, destination=g["destination"] + 1) if g is f else g for g in fields]
                require(relocate(raw, a, changed) != actual, "operand control")
                controls += 1
            require(bytes([linked[0] ^ 1])+linked[1:] != actual and
                    linked != read_va(image, a+1, len(raw)), "opcode and start controls")
            records.append(rec)

    require((len(records), len(rejected), len(iterators), len(nearest_failures)) == (379, 168, 17, 4),
            "comparison scope")
    paths = call_edges(image, body)
    by_start = {q["start"]: q["symbol"] for q in records}
    for p in paths:
        local, outer, pair = (by_start[p[k]] for k in ("local", "outer", "pair"))
        require(local == outer and "$LP$" in pair and "$LP$" not in local and
                pair.split("..L1Map")[1].split("$RP$")[0] == local.split("..L1Map")[1].split("$GT$17h")[0],
                "same map layout across the three cleanup calls")
    inputs = (HERE / "probe.rs", PAIR["L1"], NAME["HERE"] / "Cargo.lock", NAME["HERE"] / "Cargo.toml",
              RECURSION / "comparison.json", TREE["PARENT"] / "linked-comparison.json",
              WAVE / "linked-comparison.json")
    report = dict(target_sha256=sha(image), compiler=subprocess.check_output(
                      ["rustc", "+1.95.0", "-vV"], text=True).strip(),
                  inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs},
                  paths=paths, candidates=found, records=records, rejected=rejected, iterators=iterators,
                  nearest_failures=nearest_failures, operand_controls=controls)
    for name, data in (("unlinked.bin", original), ("placed.bin", placed)):
        (out / name).write_bytes(data)
    (out / "comparison.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for group in ("records", "rejected", "iterators"):
        print(group, len(report[group]), sum(q["end"]-q["start"] for q in report[group]), "bytes")
    print("operand controls", controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    dest = parser.parse_args().build_dir.resolve()
    build(dest)
    run(dest)
    for filename in FILES:
        require((dest / filename).read_bytes() == (HERE / filename).read_bytes(), filename)
    print("Compiler archives and comparison report reproduced")
