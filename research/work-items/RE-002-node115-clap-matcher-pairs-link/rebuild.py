"""Rebuild the clap add_val_to_arg and needs_more_vals pairs."""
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


def paired_roles(hits, definitions, positions, refs, body, seeds):
    # Distinguish add_val_to_arg by callers outside either pair.
    outer = {}
    records = {}
    for name in definitions:
        if "6Parser14add_val_to_arg17h" not in name:
            continue
        v, = refs[4, name]
        (o, s), = definitions[name]
        require((o, s) in hits[v] and v in seeds and len(refs[4, name][v]) >= 2,
                "add_val_to_arg witnesses")
        outer[v] = o, s
        records[v] = dict(method="two direct users", sites=refs[4, name][v])
    require(len(outer) == 2, "outer pair")
    # The two leaf sections share their entire source field vector.
    # Only one symbol has a separate use in parse_opt.
    leaf = [name for name in definitions if "10ArgMatcher15needs_more_vals17h" in name]
    require(len(leaf) == 2 and positions[leaf[0]] == positions[leaf[1]], "matched leaf pair")
    named, = [n for n in leaf if refs[4, n]]
    other, = [n for n in leaf if n != named]
    anchor, = refs[4, named]
    require(all(v not in seeds and "9parse_opt17h" in hits[v][0][1][0]
                for v, p in refs[4, named][anchor]), "parse_opt reference")
    sibling, = positions[other]-{anchor}
    leaves = {named: anchor, other: sibling}
    selected = dict(outer)
    for n, v in leaves.items():
        (o, s), = definitions[n]
        require((o, s) in hits[v] and v in seeds, "leaf role")
        selected[v] = o, s
        records[v] = dict(method="parse_opt and complement", anchor=anchor,
                          sites=refs[4, named][anchor])
    require(relocations(*selected[anchor]) == relocations(*selected[sibling]), "identical leaf fields")

    # Use two independent middle FDEs. Their outgoing calls to the leaf
    # roles distinguish the two middle symbols before linking either user.
    substitutions = {}
    middles = {}
    for v, (o, s) in outer.items():
        name, = {n for p, k, a, n in relocations(o, s) if k == 4 and "21add_single_val_to_arg" in n}
        (obj, sym), = definitions[name]
        (p, k, a, dest), = [f for f in relocations(obj, sym) if f[3] in leaves]
        candidates = []
        for x in sorted(positions[name]):
            raw = body(x)
            if x+p-a+struct.unpack_from("<i", raw, p)[0] == leaves[dest]:
                candidates.append(x)
        target, = candidates
        require(len(positions[name]) == 2 and k == 4 and (obj, sym) in hits[target], "middle roles")
        substitutions[name] = target
        middles[target] = dict(symbol=name, field=p, destination=leaves[dest], sha256=digest(body(target)))
    require(len(middles) == 2, "middle bijection")

    # Only one of two co-located names has independent direct users.
    adapter, = set(seeds)-set(selected)
    (o, s), = [(obj, sym) for obj, sym in hits[adapter] if set(refs[4, sym[0]]) == {adapter}]
    require(len({(b, f[2]) for b, f in hits[adapter]}) == 1, "same adapter section")
    selected[adapter] = o, s
    records[adapter] = dict(method="direct users", sites=refs[4, s[0]][adapter],
                            aliases=sorted(sym[0] for obj, sym in hits[adapter]))
    return selected, substitutions, records, middles


def location(n, obj, ref, members, image, ro, read, links):
    if not ref[2]:
        (o, s), = [(o, s) for o in members for s in o.syms if s[2] and s[0] == n]
    else:
        o, s = obj, ref
    i = s[2]
    raw = o.section(i)
    literals = image[ro["offset"]:ro["offset"]+ro["size"]]
    if o.secs[i]["name"] == ".rodata.str1.1":
        payload = raw[s[3]:s[3]+s[4]]
        require(payload.endswith(b"\0"), "format string terminator")
        q = unique(literals, b"\0"+payload, ro["address"])+1
        options, offset = [], -1
        while (offset := literals.find(payload, offset+1)) >= 0:
            if ro["address"]+offset != q:
                options.append(ro["address"]+offset)
        return q, dict(method="bounded merged string", alternatives=options)
    (p, k, a, f), = o.rels(i)
    require((p, k, len(raw)) == (0, 1, 24), "source Location")
    length = int.from_bytes(raw[8:16], "little")+1
    path = o.section(f[2])[f[3]+a:f[3]+a+length]
    require(len(path) == length and path.endswith(b"\0") and path.startswith(PREFIX.encode()), "vendor path")
    base = unique(literals, path, ro["address"])
    q, = [x for x, t in links.items() if t == base and read(image, x+8, 16) == raw[8:]]
    return q, dict(method="source Location", path=path[:-1].decode(), section=i,
                   source_sha256=digest(raw), path_address=base)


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
    selected, substitutions, starts, middles = paired_roles(hits, definitions, positions, refs, body, seeds)
    members = {obj for rows in definitions.values() for obj, s in rows}
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        o, s = selected[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if k == 4 and n in substitutions:
                q = substitutions[n]
                evidence.append(dict(method="middle role", alternatives=sorted(positions[n]-{q})))
            elif k == 9 and not refs[k, n] and len(definitions[n]) == 1 and len(positions[n]) == 1:
                t, = positions[n]
                q, = reverse[t]
                evidence.append(dict(method="unique GOT referent", destination=t))
            elif k in (2, 4) and len(definitions[n]) == 1 and len(positions[n]) == 1:
                q, = positions[n]
                method = "compiler section"
                evidence.append(dict(method=method, length=frames[q]["end"]-q))
            elif k == 2 and not refs[2, n]:
                q, proof = location(n, o, ref, members, image, sections[".rodata"], prior["read_va"], links)
                evidence.append(proof)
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
                            start_evidence=starts[v], section=s[2], source_candidates=len(hits[v]), unwind=unwind))
        outputs.extend(code)
        sources.extend(inputs[v])
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  uncredited_middle_roles=middles)
    return {"source-code.bin": sources, "linked-code.bin": outputs,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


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
