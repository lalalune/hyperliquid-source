"""Rebuild clap formatting and drop adapters in node #115."""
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


ERROR_ANCHORS = {
    # Debug entry, subsequent unique compiler section, compiler literal run
    0x16413b0: (0x1641570, (99, 108, 113)),
    0x164c2c0: (0x1654ac0, (100, 103)),
    0x16607f0: (0x1665a40, (42, 45)),
    0x1671600: (0x16717c0, (163, 166)),
}


def predict(seeds, frames, hits, body, image, ro, refs):
    roots = sorted(frames)
    starts, selected, names, literals = {}, {}, {}, {}
    raw = image[ro["offset"]:ro["offset"]+ro["size"]]
    for v in sorted(seeds):
        r = seeds[v]
        aliases = sorted({s[0] for o, s in hits[v]})
        options = [(o, s) for o, s in hits[v] if (s[0], s[2]) == (r["source_symbol"], r["section"])]
        if v in ERROR_ANCHORS:
            witness, seq = ERROR_ANCHORS[v]
            (obj, anchor), = hits[witness]
            (o, s), = [(o, s) for o, s in options if o == obj]
            require(witness not in seeds and v < witness and
                    not any(v < t < witness for t in ERROR_ANCHORS), "codegen unit anchor")
            f, = [ref for p, k, a, ref in o.rels(s[2]) if k == 2]
            require(f[2] == seq[0] and o.section(f[2]) == b"Error", "Debug literal")
            label = o.secs[seq[-1]]["name"].split(".L")[-1]
            q, = refs[2, label]
            payload = b"".join(o.section(i) for i in seq)
            addr = q+len(o.section(seq[-1]))-len(payload)
            offset = addr-ro["address"]
            require(offset >= 0 and raw[offset:offset+len(payload)] == payload, "literal order")
            literals[v] = dict(address=addr, sections=seq, sha256=digest(payload),
                               code_anchor=witness, anchor_name=anchor[0], symbol=label, data_anchor=q,
                               anchor_sites=refs[2, label][q])
        else:
            # The full field vector as well as the compiler body agrees
            # across all aliases. The chosen name is representative only.
            o, s = options[0]
            require(len({tuple(relocations(obj, sym)) for obj, sym in hits[v]}) == 1,
                    "same binding vector")
        require(len({obj.symbol_bytes(sym) for obj, sym in hits[v]}) == 1, "same source bytes")
        names[v] = aliases
        selected[v] = o, s
        left = right = roots.index(v)
        while roots[left] in seeds:
            left -= 1
        while roots[right] in seeds:
            right += 1
        group = roots[left:right+1]
        require(all((frames[a]["end"]+15) & ~15 == b for a, b in zip(group, group[1:])),
                "adjacent aligned boundaries")
        surrounding = []
        for t in (group[0], group[-1]):
            require(hits[t], "independent neighbor")
            surrounding.append(dict(start=t, end=frames[t]["end"], sha256=digest(body(t)),
                                    source_names=sorted({sym[0] for obj, sym in hits[t]})))
        starts[v] = dict(method="FDE and adjacent compiler bodies", group=group, neighbors=surrounding)
    require(len(set(x["address"] for x in literals.values())) == 4, "distinct Error strings")
    return selected, names, starts, literals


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
    ro, = [s for s in prior["PREV"]["sections"](image) if s["name"] == ".rodata"]
    selected, names, starts, literals = predict(seeds, frames, hits, body, image, ro, refs)
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        o, s = selected[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if k == 2 and v in literals:
                q = literals[v]["address"]
                other = sorted(x["address"] for t, x in literals.items() if t != v)
                evidence.append(dict(method="ordered literal", alternatives=other))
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
            alts = {q for obj, sym, fields, values, _, _ in plans.values()
                    for (_, kind, _, _), q in zip(fields, values) if k == kind}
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
                  literal_evidence=literals)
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
