"""Rebuild clap error constructors, positional arguments and Valued drop aliases."""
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


DROPS = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-drop-runs-link/rebuild.py"))


def locations(obj, image, ro, links, read, refs):
    literals = image[ro["offset"]:ro["offset"]+ro["size"]]
    sections = (166, 170, 171, 178, 179, 180, 181, 182, 183)
    raw = b"".join(obj.section(i) for i in sections)
    q = unique(literals, raw, ro["address"])
    placed = {}
    data = dict(literals=dict(address=q, sections=sections, sha256=digest(raw)),
                records=[], anchors=[], merged={})

    def check(i, q):
        n = obj.secs[i]["name"].removeprefix(".rodata.").removeprefix(".data.rel.ro.").removeprefix(".L")
        require(set(refs[2, n]) == {q}, f"neighboring reference {i} {n}")
        data["anchors"].append(dict(section=i, address=q, symbol=n, sites=refs[2, n][q]))

    for i in sections:
        if i in (166, 170, 178, 179):
            check(i, q)
        placed[i] = q
        q += len(obj.section(i))
    name = obj.secs[164]["name"].removeprefix(".rodata.").removeprefix(".data.rel.ro.").removeprefix(".L")
    q, = refs[2, name]
    for i in (164, 168, 172, 174, 184, 189, 192):
        if i in (164, 168, 184):
            check(i, q)
        payload = obj.section(i)
        target = bytearray(read(image, q, len(payload)))
        for p, k, a, f in obj.rels(i):
            require(k == 1 and q+p in links, "dynamic pointer location")
            target[p:p+8] = bytes(8)
        require(target == payload, "structured payload")
        if len(payload) == 24:
            (p, k, a, f), = obj.rels(i)
            length = int.from_bytes(payload[8:16], "little")+1
            path = obj.section(f[2])[a+f[3]:a+f[3]+length]
            require(p == 0 and len(path) == length and path.endswith(b"\0") and
                    read(image, links[q], length) == path, "source Location")
        if i == 189:
            require(read(image, links[q], 16) == obj.section(188), "table contents")
        data["records"].append(dict(start=q, section=i, length=len(payload),
                                    source_sha256=digest(payload)))
        placed[i] = q
        q += len(payload)
    return placed, data


def pooled(obj, f, refs, definitions, image, ro, data):
    literals = image[ro["offset"]:ro["offset"]+ro["size"]]
    raw = obj.section(f[2])[f[3]:f[3]+f[4]]
    if literals.count(raw) == 1:
        return unique(literals, raw, ro["address"])
    evidence = {}
    for o in {o for rows in definitions.values() for o, s in rows}:
        for s in o.syms:
            if s[4] != len(raw) or not s[2] or s[2] >= len(o.secs):
                continue
            n = symbol(o, s)
            if o.section(s[2])[s[3]:s[3]+s[4]] == raw and refs[2, n]:
                q, = refs[2, n]
                evidence[n] = dict(address=q, sites=refs[2, n][q])
    addr, = {r["address"] for r in evidence.values()}
    require(literals[addr-ro["address"]:addr-ro["address"]+len(raw)] == raw, "merged literal")
    data["merged"][f[3]] = dict(sorted(evidence.items()))
    return addr


def peer_role(obj, candidates, refs, links, positions):
    # The local compiler object folds the two drop_slow aliases. Find
    # the complete peer section retaining the original alternating roles.
    aliases = {s[0] for s in obj.syms if s[1] == 2 and s[2] == 117}
    require(len(aliases) == 2 and all("9drop_slow" in name for name in aliases), "Rc aliases")
    by_slot = {}
    for n in sorted(aliases):
        q, = refs[9, n]
        require(positions[n] == {links[q]}, "Rc destination")
        by_slot[q] = n
    require(len(by_slot) == 2 and len({links[q] for q in by_slot}) == 1, "two slots and one body")
    (whole, s), = [(o, f) for o, f in candidates if f[2] == 136]
    (local, f), = [(o, f) for o, f in candidates if o == obj]
    def roles(o, s):
        return [(p, k, a, n.split(".llvm.")[0]) for p, k, a, n in relocations(o, s)]
    chosen, folded = roles(whole, s), roles(local, f)
    copies = sorted(t[2] for o, t in candidates if roles(o, t) == chosen)
    changes = [(x[0], x[3], y[3]) for x, y in zip(chosen, folded, strict=True) if x != y]
    require(len(changes) == 2 and len(copies) == 5 and len(candidates) == 6 and
            all({x, y} == aliases for p, x, y in changes), "full-section consensus")
    require(whole.symbol_bytes(s) == local.symbol_bytes(f), "unrelocated section equality")
    return (whole, s), dict(alias_slots=by_slot, compiler_sections=copies, local=folded,
                            local_symbol=f[0], alias_differences=changes)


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
    obj, = [o for o, (unit, seq) in placement.items() if unit == "09"]
    run = placement[obj][1]
    drop, = [v for v in frames if run[104] < v < run[113]]
    require((run[104] == 0x1675490 and any(o == obj and s[2] == 109 for o, s in hits[drop])
             and frames[drop]["end"]-drop == 124), "identified Vec<String> drop")
    ro = sections[".rodata"]
    placed, data = locations(obj, image, ro, links, prior["read_va"], refs)
    peer, proof = peer_role(obj, hits[run[104]], refs, links, positions)
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        o, s = peer if v == run[104] else DROPS["choose"](v, hits[v], placement)
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if k == 2 and o == obj and ref[2] in placed:
                q = placed[ref[2]]
                evidence.append(dict(method="ordered source data", section=ref[2]))
            elif k == 2 and o == obj and ref[2] == 167:
                q = pooled(o, ref, refs, definitions, image, ro, data)
                evidence.append(dict(method="format literal", offset=ref[3]))
            elif k == 4 and o == obj and ref[2] == 109:
                q = drop
                evidence.append(dict(method="local Vec drop", alternatives=sorted(positions[n]-{q})))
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
            if k == 9 and q in proof["alias_slots"]:
                evidence[-1]["alternatives"] = sorted(set(proof["alias_slots"])-{q})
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
        if v == run[104]:
            local_fields = proof["local"]
            alt = slots.copy()
            for j, (pos, k, a, n) in enumerate(local_fields):
                if alt[j] in proof["alias_slots"]:
                    alt[j], = refs[9, n]
            bad = apply(v, inputs[v], local_fields, alt)
            proof["folded_mismatches"] = [j for j, (x, y) in enumerate(zip(target, bad)) if x != y]
            require(proof["folded_mismatches"], "retained folded negative")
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
                  compiler_runs=runs, rc_aliases=proof, data=data)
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
