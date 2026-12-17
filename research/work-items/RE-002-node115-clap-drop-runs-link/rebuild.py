"""Rebuild clap drop glue and its callers by compiler section order."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import tempfile


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-002-node115-clap-alloc-roles-link"
L = runpy.run_path(str(SOURCE / "rebuild.py"))
TARGET, RANGE, digest, require, symbol, relocations, apply = [L[k] for k in
    ("TARGET", "RANGE", "digest", "require", "symbol", "relocations", "apply")]


USAGE = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-usage-link/rebuild.py"))
build, unique, adjacent, PREFIX = [USAGE[k] for k in ("build", "unique", "adjacent", "PREFIX")]


# Positive entries are compiler section numbers. Negative entries mark
# intervening unassigned FDE lengths. Only their extents participate.
RUNS = {
    "00": (115, 118, 120, 122, 125, 127, 131, -181, 133, 136, 139, 141,
           144, 146, 148, -124, 150, -86, -92, 152),
    "01": (3, 8, 11, 14, 16, 19, 21),
    "02": (58, 63, 66, 68, 71, 74, 76, 78),
    "03": (24, 26, 28, 31, 33, 35, 37, 40),
    "04": (92, 94, 97, 102, 105, 107, 109, 111, 115),
    "05": (53, 56, 58, 61, 64, 69, 71, 75),
    "09": (90, 93, 95, 102, 104, -124, 113, 146),
    "12": (64, 70, 72, 75, 77, 81),
    "13": (46, 51, 53, 60),
    "14": (38, 43, -176, 47, 50, 55, -86, 57, 60),
}


def resolve_runs(hits, frames):
    choices = defaultdict(set)
    for v, rows in hits.items():
        for obj, sym in rows:
            choices[obj, sym[2]].add(v)
    placement = {}
    summary = {}
    objects = {obj for obj, i in choices}
    require(len(objects) == 16, "all codegen units")
    for unit, pattern in RUNS.items():
        matches = []
        for obj in objects:
            for start in sorted(choices[obj, pattern[0]]):
                addr, rows = start, []
                for i in pattern:
                    if addr not in frames:
                        break
                    if i < 0:
                        if frames[addr]["end"]-addr != -i:
                            break
                        rows.append(dict(start=addr, gap=-i))
                    else:
                        if addr not in choices[obj, i]:
                            break
                        rows.append(dict(start=addr, section=i, source_sha256=digest(obj.section(i)),
                                         candidates=sorted(choices[obj, i])))
                    addr = (frames[addr]["end"]+15) & ~15
                else:
                    matches.append((obj, rows))
        (obj, rows), = matches
        require(obj not in placement, "one matching run per compiler unit")
        placement[obj] = (unit, {r["section"]: r["start"] for r in rows if "section" in r})
        summary[unit] = rows
    return placement, summary


def choose(v, candidates, placement):
    if len(candidates) == 1:
        return candidates[0]
    (o, s), = [(o, s) for o, s in candidates if o in placement and placement[o][1].get(s[2]) == v]
    return o, s


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1]
              if r["section"] == ".text" and RANGE[0] <= r["start"] < 0x1678000}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    inputs = L["read_inputs"](base, frames, seeds)
    # Restrict the census to this region, including indirect witnesses.
    def body(v):
        require(v not in seeds, "measured entry used as witness")
        return prior["read_va"](image, v, frames[v]["end"]-v)
    definitions, _ = L["objects_by_name"](prior, directory)
    positions, hits, refs, witnesses = L["local_index"](frames, definitions, inputs, body)
    links = prior["PREV"]["relative_relocations"](image)
    helpers = runpy.run_path(str(base / "RE-002-node115-l1map-queue-cleanups-link/rebuild.py"))
    sections = {s["name"]: s for s in helpers["C"]["sections"](image)}
    got = sections[".got"]
    reverse = defaultdict(list)
    for q, t in links.items():
        if got["address"] <= q < got["address"]+got["size"]:
            reverse[t].append(q)
    placement, runs = resolve_runs(hits, frames)
    # Same-code Vec<String> and Vec<OsString> drops. Derive the first
    # from other users of that exact symbol and retain the second by order.
    unit, = [obj for obj in placement if placement[obj][0] == "04"]
    twin = placement[unit][1]
    name, = [symbol(unit, s) for s in unit.syms if s[1] == 2 and s[2] == 107]
    require(unit.section(107) == unit.section(109) and
            set(refs[4, name]) == {twin[107]} and twin[107] != twin[109], "drop aliases")
    twin_proof = dict(symbol=name, address=twin[107], sites=refs[4, name][twin[107]], sibling=twin[109])
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        o, s = choose(v, hits[v], placement)
        unit, positions_here = placement[o]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if k == 4 and ref[2] in positions_here:
                q = positions_here[ref[2]]
                require(q in positions[n], "local helper")
                evidence.append(dict(method="ordered section", unit=unit, section=ref[2],
                                     alternatives=sorted(positions[n]-{q})))
            elif k == 9 and not refs[k, n] and len(definitions[n]) == 1 and len(positions[n]) == 1:
                t, = positions[n]
                q, = reverse[t]
                evidence.append(dict(method="unique GOT referent", destination=t))
            elif k in (2, 4) and len(definitions[n]) == 1 and len(positions[n]) == 1:
                q, = positions[n]
                method = "compiler section"
                evidence.append(dict(method=method, length=frames[q]["end"]-q))
            else:
                q, = refs[k, n]
                callers = refs[k, n][q]
                if (k, n) not in reference_ids:
                    reference_ids[k, n] = len(references)
                    references.append(dict(kind=k, name=n, address=q, sites=callers))
                evidence.append(dict(method="disjoint compiler references", index=reference_ids[k, n]))
                used.update(t for t, offset in callers)
            bindings.append(q)
        code = apply(v, inputs[v], fields, bindings)
        plans[v] = o, s, fields, bindings, evidence, code

    outputs, sources, records = bytearray(), bytearray(), []
    for v, (o, s, fields, slots, evidence, code) in plans.items():
        r = seeds[v]
        target = prior["read_va"](image, v, r["length"])
        require(code == target and prior["read_va"](image, v+1, len(code)) != code,
                f"unmasked comparison {v:x}")
        controls = []
        for i in range(len(slots)):
            alt = slots.copy()
            alt[i] += 8
            wrong = apply(v, inputs[v], fields, alt)
            controls.append(sum(a != b for a, b in zip(target, wrong)))
        for i, ref in enumerate(evidence):
            if not ref.get("alternatives"):
                continue
            wrong_sites = []
            for q in ref["alternatives"]:
                alt = slots.copy()
                alt[i] = q
                wrong = apply(v, inputs[v], fields, alt)
                wrong_sites.append(sum(a != b for a, b in zip(target, wrong)))
            require(all(wrong_sites), "same-source substitute")
            ref["wrong_alias_mismatches"] = wrong_sites
        require(controls and all(controls), "negative field control")
        unwind = prior["profile"](image, frames[v], o, s, links)
        records.append(dict(id=r["id"], start=v, length=len(code), end=v+len(code), source_symbol=symbol(o, s),
                            dependency=r["dependency"], source_sha256=digest(inputs[v]),
                            sha256=digest(code), offset=len(outputs), source_offset=len(sources),
                            fields=fields, bindings=slots, references=evidence,
                            before_raw_equal_bytes=sum(a == b for a, b in zip(inputs[v], target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            unit=placement[o][0], section=s[2], source_candidates=len(hits[v]), unwind=unwind))
        outputs.extend(code)
        sources.extend(inputs[v])
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  compiler_runs=runs, sibling_proof=twin_proof)
    return {"source-code.bin": sources, "linked-code.bin": outputs,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    paths = parser.add_mutually_exclusive_group()
    paths.add_argument("--objects", type=Path)
    paths.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        directory = args.objects or build(base, (args.build_dir or Path(tmp)).resolve())
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), image)
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()
