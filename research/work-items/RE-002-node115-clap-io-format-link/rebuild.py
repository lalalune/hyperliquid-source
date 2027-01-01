"""Rebuild the initial clap formatting methods in node #115."""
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


def sequence(frames, seeds, hits, body):
    (o, anchor), = hits[0x162c890]
    require(anchor[2] == 21 and "10is_new_arg" in anchor[0], "clap parser anchor")
    start, addresses, sections = 0x162c890, {}, []
    for i in (21, 19, 17, 16, 14, 13, 11, 9, 7, 5, 3):
        raw = o.section(i)
        if i != 21:
            start -= (len(raw)+15) & ~15
        f, = [s for obj, s in hits[start] if obj == o and s[2] == i]
        require(frames[start]["end"] == start+len(raw), "source extent")
        addresses[i] = start
        item = dict(section=i, start=start, length=len(raw), source_sha256=digest(raw), symbol=f[0])
        if start not in seeds:
            item["target_sha256"] = digest(body(start))
        sections.append(item)
    selected, starts, aliases = {}, {}, {}
    for v, r in seeds.items():
        i = r["section"]
        require(addresses[i] == v, "aligned compiler order")
        s, = [s for obj, s in hits[v] if obj == o and s[2] == i]
        require(s[0] == r["source_symbol"], "named section")
        selected[v] = o, s
        starts[v] = dict(method="FDE and compiler order", anchor=addresses[21], section=i)
        aliases[v] = sorted({f[0] for y, f in hits[v]})
    return o, addresses, selected, starts, aliases, sections


def predict(frames, seeds, hits, body, image, ro, links, positions, refs, prior):
    o, addr, selected, starts, names, trace = sequence(frames, seeds, hits, body)
    proof = dict(chain=trace, tables={})
    for i, index, offset in ((3, 273, 24), (5, 224, 32)):
        methods = {p: symbol(o, f) for p, k, a, f in o.rels(index) if k == 1 and a == 0}
        require(methods[offset] == seeds[addr[i]]["source_symbol"], "table method")
        q, = [q-offset for q, t in links.items() if t == addr[i]]
        raw = o.section(index)
        require(prior["read_va"](image, q, len(raw)) == raw and
                all(links[q+p] in positions[n] for p, n in methods.items()), "vtable payload")
        proof["tables"][index] = dict(address=q, source_sha256=digest(raw),
                                       members=[dict(offset=p, symbol=n, address=links[q+p])
                                                for p, n in methods.items()])
        starts[addr[i]].update(table=q, slot=q+offset)

    # The non-mergeable Error and Display literals are emitted together.
    data = image[ro["offset"]:ro["offset"]+ro["size"]]
    label = o.secs[226]["name"].split(".L")[-1]
    t, = refs[2, label]
    b = o.section(221)+o.section(226)
    options, j = [], -1
    while (j := data.find(b, j+1)) >= 0:
        options.append(ro["address"]+j)
    q = t-len(o.section(221))
    require(q in options and len(options) > 1 and o.section(221) == b"Error", "Error literal")
    proof["literal"] = dict(address=q, sha256=digest(b), data_anchor=t, name=label, sites=refs[2, label][t])
    return selected, names, starts, proof, q, options


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1]
              if r["section"] == ".text" and 0x162c3b0 <= r["start"] < 0x1678000}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    definitions, _ = L["objects_by_name"](prior, directory)
    inputs = source_inputs(definitions, frames, seeds)
    # Restrict the census to this region, including indirect witnesses.
    def body(v):
        require(v not in seeds, "measured entry used as witness")
        return prior["read_va"](image, v, frames[v]["end"]-v)
    positions, hits, refs, witnesses = L["local_index"](frames, definitions, inputs, body)
    links = prior["PREV"]["relative_relocations"](image)
    ro, = [s for s in prior["PREV"]["sections"](image) if s["name"] == ".rodata"]
    selected, names, starts, proof, literal, options = predict(
        frames, seeds, hits, body, image, ro, links, positions, refs, prior)
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        o, s = selected[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if k == 2 and ref[2] == 221:
                q = literal
                evidence.append(dict(method="adjacent string", alternatives=sorted(set(options)-{q})))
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

    for v, (o, s, fs, slots, evidence, code) in plans.items():
        for i, (p, k, a, n) in enumerate(fs):
            if k not in (4, 9):
                continue
            if k == 4:
                alts = {0x162c4e0, 0x162c820}
            else:
                alts = {q for name in ("memcpy", "_rjem_sdallocx") for q in refs[9, name]}
            evidence[i]["alternatives"] = sorted(alts-{slots[i]})
            require(evidence[i]["alternatives"], "same-kind substitutions")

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
                            start_evidence=starts[v], compatible_symbols=names[v],
                            section=s[2], source_candidates=len(hits[v]), unwind=unwind))
        outputs.extend(code)
        sources.extend(inputs[v])
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  placement_evidence=proof)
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
