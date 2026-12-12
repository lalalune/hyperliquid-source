"""Rebuild the clap add_single_val_to_arg pair for node #115."""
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


def parser_location(image, prior, o, ro, links):
    payload = o.section(262)
    (p, k, a, f), = o.rels(262)
    size = int.from_bytes(payload[8:16], "little")+1
    path = o.section(f[2])[f[3]+a:f[3]+a+size]
    require((p, k, payload[:8]) == (0, 1, bytes(8)) and path == (PREFIX+"/src/app/parser.rs\0").encode(),
            "parser Location")
    b = image[ro["offset"]:ro["offset"]+ro["size"]]
    addr = unique(b, path, ro["address"])
    options = sorted(q for q, t in links.items() if t == addr and
                     prior["read_va"](image, q+8, 8) == payload[8:16])
    chosen, = [q for q in options if prior["read_va"](image, q+8, 16) == payload[8:]]
    line, col = struct.unpack_from("<II", payload, 16)
    return chosen, sorted(set(options)-{chosen}), dict(path=path[:-1].decode(), start=addr, line=line, column=col)


def predict(seeds, hits, frames, positions, refs, definitions):
    # Verify an uninterrupted run of seven parser sections. Predict
    # the order of the final equal-shaped pair by compiler section order.
    first, second = sorted(seeds)
    (o, _), = [(o, f) for o, f in hits[first] if f[2] == 78]
    cursor = second
    trace = []
    choices = {}
    for i in (81, 78, 76, 74, 72, 69, 66):
        if i != 81:
            cursor -= (len(o.section(i))+15) & ~15
        f, = [f for obj, f in hits[cursor] if obj == o and f[2] == i]
        require(frames[cursor]["end"] == cursor+f[4], "ordered FDE")
        if cursor in seeds:
            choices[cursor] = o, f
        trace.append(dict(address=cursor, section=i, symbol=f[0], source_sha256=digest(o.section(i))))
    require(sorted(choices) == [first, second] and o.section(78) == o.section(81), "same source shapes")
    # The two next callees have identical compiler bodies and relocation
    # vectors. An independent parse_opt call names one of the two.
    names = [name for name in definitions if "10ArgMatcher15needs_more_vals17h" in name]
    require(len(names) == 2 and positions[names[0]] == positions[names[1]], "matched callees")
    label, = [name for name in names if refs[4, name]]
    other, = [name for name in names if name != label]
    target, = refs[4, label]
    (user, p), = refs[4, label][target]
    (obj, fn), = hits[user]
    require(obj == o and "6Parser9parse_opt17h" in fn[0], "independent parser call")
    remaining, = positions[other]-{target}
    (a,), (b,) = [definitions[n] for n in (label, other)]
    require(relocations(*a) == relocations(*b) and a[0].symbol_bytes(a[1]) == b[0].symbol_bytes(b[1]),
            "same leaf source")
    known = {label: target, other: remaining}
    return choices, known, dict(chain=trace, parser=user, parser_offset=p, call_name=label, callees=known)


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
    # Keep the earlier outer callers out of the index. The two
    # identical leaf sections are never admitted as witnesses.
    region = {v: f for v, f in frames.items() if v not in (0x162f9c0, 0x162fc50, 0x1665910)}
    positions, hits, refs, witnesses = L["local_index"](region, definitions, inputs, body)
    links = prior["PREV"]["relative_relocations"](image)
    helpers = runpy.run_path(str(base / "RE-002-node115-l1map-queue-cleanups-link/rebuild.py"))
    sections = {s["name"]: s for s in helpers["C"]["sections"](image)}
    got = sections[".got"]
    reverse = defaultdict(list)
    for q, t in links.items():
        if got["address"] <= q < got["address"]+got["size"]:
            reverse[t].append(q)
    choices, names, proof = predict(seeds, hits, frames, positions, refs, definitions)
    require(set(proof["callees"].values()).isdisjoint(witnesses), "leaf as witness")
    loc, others, data = parser_location(image, prior, choices[min(seeds)][0], sections[".rodata"], links)
    proof["parser_sha256"] = digest(body(proof["parser"]))
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        o, s = choices[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if k == 4 and n in names:
                q = names[n]
                evidence.append(dict(method="parse_opt and complement", alternatives=sorted(positions[n]-{q})))
            elif k == 2 and ref[2] == 262:
                q = loc
                evidence.append(dict(method="unique parser Location", alternatives=others))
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
                  placement_evidence=proof, location=data)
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
