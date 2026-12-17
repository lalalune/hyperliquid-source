"""Rebuild three clap Format methods from disjoint node #115 references."""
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


def predict(seeds, definitions, frames, hits, refs, positions, body, ro, image):
    selected, starts, roles = {}, {}, {}
    helper_name, = [n for n in definitions if "4clap3app4help4Help9write_arg17h" in n]
    (o, s), = definitions[helper_name]
    src = o.symbol_bytes(s)
    fields = relocations(o, s)
    lo, hi = 3089, 6458
    decoder = L["cs"].Cs(L["cs"].CS_ARCH_X86, L["cs"].CS_MODE_64)
    instructions = {i.address for i in decoder.disasm(src, 0)}
    require(lo in instructions and hi in instructions and len(src) == 10465, "Help source boundaries")
    block = src[lo:hi]
    fs = [(p-lo, k, a, n) for p, k, a, n in fields if lo <= p < hi]
    require(all(p+4 <= len(block) for p, k, a, n in fs), "partial relocation")
    candidates = []
    for v, fr in frames.items():
        if v in seeds or fr["end"]-v < hi:
            continue
        b = body(v)[lo:hi]
        values = [v+lo+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, n in fs]
        if apply(v+lo, block, fs, values) == b:
            candidates.append((v, values))
    helper, values = candidates[0]
    require(len(candidates) == 1, "unique Help reference interval")
    data = body(helper)
    require(len(data) == len(src)+22, "retain full helper length gap")
    predicted = {}
    for (p, k, a, n), q in zip(fs, values):
        if "clap..fmt..Format" in n:
            require(k == 2 and a == -4 and q in positions[n], "named Format address")
            predicted.setdefault(n, []).append((p+lo, q))
    require({n for n in predicted} == {r["source_symbol"] for r in seeds.values()}, "three named formatters")
    proof = dict(helper=dict(start=helper, symbol=helper_name, length=len(data), source_length=len(src),
                             sha256=digest(data), source_sha256=digest(src), offset=lo, end_offset=hi,
                             fields=fs, targets=values, block_sha256=digest(data[lo:hi]),
                             source_block_sha256=digest(block), credited=False))
    for n, uses in predicted.items():
        v, = {q for p, q in uses}
        require(v in seeds and seeds[v]["source_symbol"] == n and len(positions[n]) == 5,
                "three disjoint source references")
        (obj, method), = definitions[n]
        require((obj, method) in hits[v] and method[2] == seeds[v]["section"], "compiler method")
        selected[v] = obj, method
        extra = []
        if refs[2, n]:
            require(set(refs[2, n]) == {v}, "other users of formatter")
            extra = refs[2, n][v]
        starts[v] = dict(method="named write_arg fields", offsets=[p for p, q in uses],
                         candidates=sorted(positions[n]), other_sites=extra)
    require(len(selected) == 3 and sum(bool(s["other_sites"]) for s in starts.values()) == 2,
            "two corroborated and one local formatter")

    # Two Display instantiations have the same 26-byte bodies.
    # Exactly one sits in a contiguous group of four methods in
    # its compiler unit. Text order of the 23- and 29-byte
    # neighbors differs from section-index order, so test both.
    methods = {}
    for v, (obj, method) in selected.items():
        n, = {n for p, k, a, n in relocations(obj, method) if (p, k) == (36, 2)}
        (z, f), = definitions[n]
        methods[method[2]] = (v, n, z, f)
    va, name, unit, first = methods[111]
    vb, other, _, second = methods[117]
    vc, third, _, last = methods[113]
    require((first[2], second[2], last[2]) == (11, 20, 58) and
            positions[name] == positions[other] and len(positions[name]) == 2, "Display duplicate")
    def section(i):
        s, = [s for s in unit.syms if s[2] == i and s[1] == 2]
        return s
    require([section(i)[4] for i in (11, 13, 15, 36)] == [26, 29, 23, 611], "Display cluster")
    runs = []
    for start in sorted(positions[name]):
        for order in ((11, 13, 15, 36), (11, 15, 13, 36)):
            v = start
            run = []
            for index in order:
                t = section(index)
                if v not in positions[t[0]] or frames[v]["end"] != v+t[4]:
                    break
                run.append(dict(address=v, section=index, symbol=t[0], sha256=digest(body(v))))
                v = (frames[v]["end"]+15) & ~15
            runs.append(dict(start=start, order=order, matches=run))
    q, = [g["start"] for g in runs if len(g["matches"]) == 4]
    r, = positions[other]-{q}
    t, = positions[third]
    proof["display_runs"] = runs
    targets = {q, r, t}
    require(len(targets) == 3, "three Display addresses")
    for v, where, how in ((va, q, "Display and ArgMatcher cluster"),
                          (vb, r, "remaining 26-byte Display"), (vc, t, "unique 25-byte Display")):
        roles[v, 36] = where, dict(method=how, alternatives=sorted(targets-{where}))
        obj, method = selected[v]
        fmt, = [f for p, k, a, f in obj.rels(method[2]) if p == 55]
        raw = obj.section(fmt[2])[fmt[3]:fmt[3]+fmt[4]]
        ref, = refs[2, symbol(obj, fmt)]
        offset = ro["offset"]+ref-ro["address"]
        require(len(raw) == 2 and image[offset:offset+2] == raw, "corroborated format string")
    return selected, starts, roles, proof


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    all_frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    frames = {v: fr for v, fr in all_frames.items() if RANGE[0] <= v < 0x1678000}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    definitions, _ = L["objects_by_name"](prior, directory)
    inputs = source_inputs(definitions, frames, seeds)
    archived = L["read_inputs"](base, frames, {v: r for v, r in seeds.items() if not r["new"]})
    require(all(inputs[v] == b for v, b in archived.items()), "historical compiler sources")
    # Restrict the census to this region, including indirect witnesses.
    def body(v):
        require(v not in seeds, "measured entry used as witness")
        return prior["read_va"](image, v, frames[v]["end"]-v)
    positions, hits, refs, witnesses = L["local_index"](frames, definitions, inputs, body)
    links = prior["PREV"]["relative_relocations"](image)
    ro, = [t for t in prior["PREV"]["sections"](image) if t["name"] == ".rodata"]
    selected, starts, roles, proof = predict(seeds, definitions, frames, hits, refs, positions, body, ro, image)
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        o, s = selected[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if (v, p) in roles:
                q, detail = roles[v, p]
                evidence.append(detail.copy())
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
        require(not r["new"] or r["source"]["offset"] == len(sources), "source interval")
        records.append(dict(id=r["id"], start=v, length=len(code), end=v+len(code), source_symbol=symbol(o, s),
                            dependency=r["dependency"], source_sha256=digest(inputs[v]),
                            sha256=digest(code), offset=len(outputs), source_offset=len(sources),
                            fields=fields, bindings=slots, references=evidence,
                            before_raw_equal_bytes=sum(a == b for a, b in zip(inputs[v], target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            start_evidence=starts[v], new=r["new"],
                            section=s[2], source_candidates=len(hits[v]), unwind=unwind))
        outputs.extend(code)
        sources.extend(inputs[v])
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": outputs,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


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
