"""Rebuild clap vendor, iterator, hash table and error methods."""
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


def select(v, candidates, placement):
    if len(candidates) > 1 and len({(o, s[2]) for o, s in candidates}) == 1:
        names = sorted(symbol(o, s) for o, s in candidates)
        require(v == 0x1669660 and len(names) == 2, "shared compiler section")
        return min(candidates, key=lambda x: symbol(*x)), names
    return DROPS["choose"](v, candidates, placement), []


def constant(o, ref, image, ro, links, read):
    payload = o.section(ref[2])
    literals = image[ro["offset"]:ro["offset"]+ro["size"]]
    if o.secs[ref[2]]["name"].startswith(".rodata."):
        raw = payload[ref[3]:ref[3]+ref[4]] if ref[4] else payload
        return unique(literals, raw, ro["address"]), dict(method="unique literal", sha256=digest(raw))
    (p, k, a, anchor), = o.rels(ref[2])
    require((p, k, len(payload)) == (0, 1, 24), "source Location")
    n = int.from_bytes(payload[8:16], "little")+1
    path = o.section(anchor[2])[anchor[3]+a:anchor[3]+a+n]
    require(path == (PREFIX + "/src/args/arg_matcher.rs\0").encode(), "vendor path")
    addr = unique(literals, path, ro["address"])
    q, = [q for q, t in links.items() if t == addr and read(image, q+8, 16) == payload[8:]]
    return q, dict(method="source Location", address=addr, path=path[:-1].decode(),
                   source_sha256=digest(payload))


def jump_table(v, o, s, i, image, ro):
    raw, rels = o.section(i), o.rels(i)
    require(len(rels) == 42 and raw == bytes(168), "source jump table")
    for j, (p, k, a, f) in enumerate(rels):
        require((p, k, f[2], f[3]) == (4*j, 2, s[2], 0) and 0 <= a-p < s[4], "source entry")
    # Locate the first PC32 by its independently computed destination.
    # Then require the complete ordered table, including all duplicates.
    start = ro["offset"]
    literals = image[start:start+ro["size"]//4*4]
    refs = [ro["address"] + 4*j for j, (d,) in enumerate(struct.iter_unpack("<i", literals))
            if ro["address"] + 4*j + d == v+rels[0][2]]
    def encode(q):
        return b"".join(struct.pack("<i", v+a-p-q) for p, k, a, f in rels)
    q, = [x for x in refs if literals[x-ro["address"]:x-ro["address"]+len(raw)] == encode(x)]
    return q, dict(method="ordered jump table", section=i, first_entry_candidates=refs,
                   fields=[(p, k, a, f[2]) for p, k, a, f in rels], sha256=digest(encode(q)))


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
    placement, runs = DROPS["resolve_runs"](hits, frames)
    shared = {}
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        (o, s), aliases = select(v, hits[v], placement)
        if aliases:
            shared[v] = aliases
        unit, positions_here = placement.get(o, (None, {}))
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if k == 2 and v == 0x166abb0 and ref[2] == 39:
                q, proof = jump_table(v, o, s, ref[2], image, sections[".rodata"])
                evidence.append(proof)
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
            elif k == 2 and ref[2] and not refs[k, n]:
                q, proof = constant(o, ref, image, sections[".rodata"], links, prior["read_va"])
                evidence.append(proof)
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
                            unit=placement.get(o, (None,))[0], section=s[2], source_candidates=len(hits[v]), unwind=unwind))
        outputs.extend(code)
        sources.extend(inputs[v])
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  compiler_runs=runs, shared_symbols=shared)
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
