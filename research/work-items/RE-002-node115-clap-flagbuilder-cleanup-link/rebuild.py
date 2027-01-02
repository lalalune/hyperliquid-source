"""Rebuild node #115 clap FlagBuilder cleanup with independent drop clusters."""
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


def predict(prior, directory, seeds, hits, positions, refs, frames, image, links, reverse):
    def body(v):
        require(v not in seeds, "caller as witness")
        return prior["read_va"](image, v, frames[v]["end"]-v)

    def unit(key):
        path, = sorted(directory.glob("w5_cli*.clap-*.clap.*-cgu."+key+".*.o"))
        return prior["NAME"]["Object"](path.read_bytes())

    def method(o, i):
        s, = [s for s in o.syms if s[1] == 2 and s[2] == i]
        return s

    def target(v, p, a=-4):
        return v+p-a+struct.unpack_from("<i", body(v), p)[0]

    def next_start(v):
        return (frames[v]["end"]+15) & ~15

    v, = seeds
    (o, s), = hits[v]
    require(s[2] == 51 and "FlagBuilder" in s[0], "flag conversion")
    fields = relocations(o, s)
    base, = {n for p, k, a, n in fields if (p, k, a) == (30, 9, -4)}
    drop, = {n for p, k, a, n in fields if (p, k, a) == (365, 4, -4)}
    require(drop == method(o, 70)[0] and "base..Base" in base, "local Base drop and Base conversion")
    a, b = unit("13"), unit("09")
    # The builder has a forward reference to a local Base drop.
    # Require the matching Valued and tuple drops in section order.
    group = adjacent(o, (70, 72, 83), frames, body, seeds)
    root, valued, strings = [group["selected"][i] for i in (70, 72, 83)]
    require(v < root and len(group["candidates"][70]) == 7, "forward local drop cluster")
    for i, j in ((70, 51), (72, 53), (83, 60)):
        require(o.section(i) == a.section(j) and
                method(o, i)[0].split(".llvm.")[0] == method(a, j)[0].split(".llvm.")[0],
                "shared drop role")
    local = adjacent(a, (46, 51, 53, 60), frames, body, seeds)
    arg = local["selected"][46]
    require((root, valued, strings) == tuple(local["selected"][i] for i in (51, 53, 60)),
            "Arg and local three-section suffix")
    color, = {n for k, n in refs if k == 9 and "Colorizer3new" in n}
    slot, = refs[9, color]
    at = links[slot]
    require(next_start(v) == at and next_start(at) == arg, "colorizer between FlagBuilder and Arg")
    foreign = adjacent(b, (83, 90, 93, 95, 102, 104), frames, body, seeds)
    other = foreign["selected"][90]
    require(set(local["candidates"][46]) == {arg, other} and other != arg,
            "different group around other Arg")

    proof = dict(local=group, arg_drops=local, other=foreign,
                 colorizer=dict(symbol=color, got=slot, address=at, sites=refs[9, color][slot]),
                 arg_witnesses=[], callers=[])
    # Bind the allocator and unwind fields from independent references.
    # The local drop fields in the disjoint Arg methods are read only
    # after predicting their destinations from the two different runs.
    for obj, index, addr, indices, run in ((a, 46, arg, (51, 53, 60), local),
                                            (b, 90, other, (102, 104, 113), foreign)):
        m = method(obj, index)
        fs = relocations(obj, m)
        destinations = []
        for p, k, add, f in obj.rels(index):
            name = symbol(obj, f)
            if f[2] in indices:
                if f[2] in run["selected"]:
                    q = run["selected"][f[2]]
                else:
                    q, = positions[name]-{strings}
            else:
                q, = refs[k, name]
            destinations.append(q)
        code = apply(addr, obj.symbol_bytes(m), fs, destinations)
        require(code == body(addr), "independent Arg witness")
        proof["arg_witnesses"].append(dict(start=addr, symbol=m[0], fields=fs,
                                            bindings=destinations, sha256=digest(code)))
    # Cross-check the conversion and cleanup roles with sibling
    # callers. Neither reads the measured FlagBuilder.
    for obj, index, choices in ((a, 89, {51: root, 53: valued}),
                                (b, 24, {102: foreign["selected"][102]})):
        m = method(obj, index)
        start, = positions[m[0]]
        sites = []
        for p, k, add, f in obj.rels(index):
            if f[2] in choices:
                q = choices[f[2]]
                require(k == 4 and target(start, p, add) == q, "disjoint cleanup calls")
                sites.append(dict(offset=p, destination=q, symbol=symbol(obj, f)))
        require(len(sites) == (4 if index == 89 else 1), "sibling cleanup sites")
        proof["callers"].append(dict(start=start, symbol=m[0], sha256=digest(body(start)), sites=sites))
    q, = refs[9, base]
    dest, = positions[base]
    require(links[q] == dest and reverse[dest] == [q], "Base conversion slot")
    proof["base_conversion"] = dict(symbol=base, got=q, destination=dest, sites=refs[9, base][q])
    return {(v, drop): (root, dict(method="local Base, Valued and tuple cluster",
                                   alternatives=sorted(positions[drop]-{root})))}, proof


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    all_frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    frames = {v: fr for v, fr in all_frames.items() if RANGE[0] <= v < 0x1678000}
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
    roles, proof = predict(prior, directory, seeds, hits, positions, refs, frames, image,
                           links, reverse)
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        (o, s), = hits[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if (v, n) in roles:
                q, item = roles[v, n]
                evidence.append(item.copy())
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
                            section=s[2], source_candidates=len(hits[v]), unwind=unwind))
        outputs.extend(code)
        sources.extend(inputs[v])
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  drop_evidence=proof)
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
