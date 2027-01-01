"""Rebuild new clap support sections, Rust drop glue and B-tree bulk_push."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import tempfile
import struct


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-002-node115-clap-alloc-roles-link"
L = runpy.run_path(str(SOURCE / "rebuild.py"))
TARGET, RANGE, digest, require, symbol, relocations, apply = [L[k] for k in
    ("TARGET", "RANGE", "digest", "require", "symbol", "relocations", "apply")]


USAGE = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-usage-link/rebuild.py"))
build, unique, adjacent, PREFIX = [USAGE[k] for k in ("build", "unique", "adjacent", "PREFIX")]


DROPS = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-drop-runs-link/rebuild.py"))


def check_registry(path, records):
    # Reject every overlap except reintegration of this same body.
    ranges = [(r["start"], r["end"]) for r in records]
    require(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), "packet overlap")
    rows = json.loads(path.read_bytes())["windows"]
    for t in rows:
        if t["target"] != "node115" or t["end"] <= ranges[0][0] or t["start"] >= ranges[-1][1]:
            continue
        for r in records:
            if t["end"] <= r["start"] or t["start"] >= r["end"]:
                continue
            require((r["id"], r["start"], r["end"], r["sha256"]) ==
                    (t["id"], t["start"], t["end"], t["target_body_sha256"]),
                    "registry collision " + t["id"])


def source_inputs(definitions, frames, seeds):
    result = {}
    for v, r in seeds.items():
        src = r["source"]
        raw, = {o.symbol_bytes(s) for o, s in definitions[r["source_symbol"]]
                if s[2] == r["section"]}
        require(frames[v]["end"] == v+len(raw) == v+r["length"] and digest(raw) == src["body_sha256"],
                "compiler section and FDE")
        result[v] = raw
    return result


def support_data(hits, placement, refs, image, ro, links, read):
    tree, search = [hits[v][0][0] for v in (0x1640b80, 0x1655720)]
    validator, = [o for o, (unit, rows) in placement.items() if unit == "03"]
    result = {}
    proof = dict(locations=[], anchors=[])
    indexes = (153, 162, 169, 176, 179)
    blob = b"".join(tree.section(i) for i in indexes)
    literals = image[ro["offset"]:ro["offset"]+ro["size"]]
    def anchor(o, i):
        name = o.secs[i]["name"].removeprefix(".data.rel.ro.").removeprefix(".rodata.").removeprefix(".L")
        pos, = refs[2, name]
        proof["anchors"].append(dict(symbol=name, address=pos, sites=refs[2, name][pos]))
        return pos

    candidates = []
    offset = -1
    while (offset := literals.find(blob, offset+1)) >= 0:
        candidates.append(ro["address"]+offset)
    q = anchor(tree, 162)-len(tree.section(153))
    require(q in candidates, "assertion cluster")
    proof["assertions"] = dict(address=q, length=len(blob), sections=indexes,
                               sha256=digest(blob), candidates=candidates)
    for i in indexes:
        if i in (169, 176):
            require(anchor(tree, i) == q, "assertion neighbors")
        result[tree, i] = q
        q += len(tree.section(i))

    def location(o, i, q):
        raw = o.section(i)
        (p, k, a, f), = o.rels(i)
        require((p, k, len(raw)) == (0, 1, 24) and raw[:8] == bytes(8), "source Location")
        n = int.from_bytes(raw[8:16], "little")+1
        path = o.section(f[2])[a+f[3]:a+f[3]+n]
        require(len(path) == n and path.endswith(b"\0"), "terminated compiler path")
        base = unique(literals, path, ro["address"])
        alternatives = sorted(x for x, t in links.items() if t == base and
                              read(image, x+8, 16) == raw[8:])
        require(q in alternatives, "path, line and column")
        proof["locations"].append(dict(address=q, section=i, path=path[:-1].decode(),
                                       candidates=alternatives, source_sha256=digest(raw)))
        result[o, i] = q

    # All eleven Location records. The middle nine each have separate
    # compiler references, bracketing the two outside records by order.
    q = anchor(tree, 157)-24
    for j, i in enumerate((155, 157, 160, 163, 165, 167, 170, 172, 174, 177, 180)):
        if 0 < j < 10:
            require(anchor(tree, i) == q+j*24, "Location neighbors")
        location(tree, i, q+j*24)

    # The first record of the next unit starts immediately after this
    # independently referenced 32-byte table in the validator block.
    base = anchor(validator, 131)
    raw = validator.section(131)
    (p, kind, a, ref), = validator.rels(131)
    require((len(raw), p, kind, a) == (32, 24, 1, 0) and base+p in links and
            raw == read(image, base, 24)+bytes(8), "validator table")
    location(search, 211, base+32)
    return result, proof


def corroborate(hits, frames, seeds, placement, refs):
    records = {}
    for v in sorted(seeds):
        obj, s = DROPS["choose"](v, hits[v], placement)
        require(s[2] == seeds[v]["section"] and symbol(obj, s) == seeds[v]["source_symbol"],
                "compiler identity")
        unit, run = placement.get(obj, (None, {}))
        if run.get(s[2]) == v:
            records[v] = dict(method="ordered group", unit=unit, section=s[2])
        elif set(refs[4, symbol(obj, s)]) == {v}:
            records[v] = dict(method="direct users", sites=refs[4, symbol(obj, s)][v])
    # Formatting adapters have no direct user in the index. Bracket
    # each cluster between independently discovered neighbors.
    for indexes in ((15, 13, 36), (22, 58, 62, 60)):
        candidates = []
        for left, rows in hits.items():
            if left in seeds:
                continue
            for obj in {o for o, s in rows if s[2] == indexes[0]}:
                q = left
                trace = []
                for i in indexes:
                    if not any(o == obj and s[2] == i for o, s in hits.get(q, ())):
                        break
                    trace.append(q)
                    q = (frames[q]["end"]+15) & ~15
                else:
                    candidates.append(trace)
        trace, = candidates
        require(trace[-1] not in seeds and all(t in seeds for t in trace[1:-1]), "adapter bounds")
        for t in trace[1:-1]:
            records[t] = dict(method="adjacent adapters", sections=indexes, addresses=trace)
    require(set(records) == set(seeds), "incomplete placement evidence")
    return records


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1]
              if r["section"] == ".text" and RANGE[0] <= r["start"] < 0x1678000}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    definitions, _ = L["objects_by_name"](prior, directory)
    inputs = source_inputs(definitions, frames, seeds)
    # Restrict the census to this region, including indirect witnesses.
    def body(v):
        require(v not in seeds, "measured entry used as witness")
        return prior["read_va"](image, v, frames[v]["end"]-v)
    positions, hits, refs, witnesses = L["local_index"](frames, definitions, inputs, body)
    links = prior["PREV"]["relative_relocations"](image)
    helpers = runpy.run_path(str(base / "RE-002-node115-l1map-queue-cleanups-link/rebuild.py"))
    sections = {s["name"]: s for s in helpers["C"]["sections"](image)}
    got = sections[".got"]
    reverse = defaultdict(list)
    for q, t in links.items():
        if got["address"] <= q < got["address"]+got["size"]:
            reverse[t].append(q)
    placement, runs = DROPS["resolve_runs"](hits, frames)
    starts = corroborate(hits, frames, seeds, placement, refs)
    addresses, support = support_data(hits, placement, refs, image, sections[".rodata"], links, prior["read_va"])
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        o, s = DROPS["choose"](v, hits[v], placement)
        unit, positions_here = placement.get(o, (None, {}))
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if k == 2 and (o, ref[2]) in addresses:
                q = addresses[o, ref[2]]
                if ref[2] in support["assertions"]["sections"]:
                    anchor = support["assertions"]
                    other = [q+t-anchor["address"] for t in anchor["candidates"] if t != anchor["address"]]
                else:
                    loc, = [r for r in support["locations"] if r["address"] == q]
                    other = [t for t in loc["candidates"] if t != q]
                require(other, "data alternatives")
                evidence.append(dict(method="ordered data", section=ref[2], alternatives=other))
            elif k == 4 and ref[2] in positions_here:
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
                require(len(refs[k, n]) == 1, f"unplaced {v:x} {k} {n}")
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
            require(all(wrong_sites), "same-source or duplicate-data substitute")
            ref["wrong_alias_mismatches"] = wrong_sites
        require(controls and all(controls), "negative field control")
        unwind = prior["profile"](image, frames[v], o, s, links)
        require(r["source"]["offset"] == len(sources), "source interval")
        records.append(dict(id=r["id"], start=v, length=len(code), end=v+len(code), source_symbol=symbol(o, s),
                            dependency=r["dependency"], source_sha256=digest(inputs[v]),
                            sha256=digest(code), offset=len(outputs), source_offset=len(sources),
                            fields=fields, bindings=slots, references=evidence,
                            before_raw_equal_bytes=sum(a == b for a, b in zip(inputs[v], target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            start_evidence=starts[v], unit=placement.get(o, (None,))[0], section=s[2], source_candidates=len(hits[v]), unwind=unwind))
        outputs.extend(code)
        sources.extend(inputs[v])
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  compiler_runs=runs, support_data=support)
    return {"source-code.bin": sources, "linked-code.bin": outputs,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    paths = parser.add_mutually_exclusive_group()
    paths.add_argument("--objects", type=Path)
    paths.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        directory = args.objects or build(base, (args.build_dir or Path(tmp)).resolve())
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), image)
    check_registry(args.registry or base.parent / "byte-windows.json",
                   json.loads(outputs["linked-comparison.json"])["records"])
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()
