"""Rebuild clap add_arg_ref via the RawVec symbol emitted in textwrap."""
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


def growth(image, prior, directory, o, s, frames, positions, refs, links, reverse):
    name, = [n for p, k, a, n in relocations(o, s) if p == 234 and k == 9]
    defs = []
    for path in sorted(directory.glob("w5_cli*.textwrap-*.rcgu.o")):
        obj = prior["NAME"]["Object"](path.read_bytes())
        defs.extend((obj, f) for f in obj.syms if f[1] == 2 and f[2] and f[0] == name)
    (tw, grow), = defs
    (p, k, a, callee), (p2, k2, a2, failure) = relocations(tw, grow)
    finish, = [f for f in tw.syms if f[1] == 2 and f[0] == callee]
    require(grow[4] == 88 and finish[4] == 135 and (k, k2) == (4, 9), "textwrap growth pair")
    bindings, witnesses = [], []
    for label in [failure]+[n for p, k, a, n in relocations(tw, finish)]:
        q, = refs[9, label]
        bindings.append(q)
        witnesses.append(dict(name=label, slot=q, sites=refs[9, label][q]))
    options = []
    for t in sorted(frames):
        if frames[t]["end"]-t != grow[4]:
            continue
        helper = (frames[t]["end"]+15) & ~15
        if helper not in frames or frames[helper]["end"]-helper != finish[4]:
            continue
        first = apply(t, tw.symbol_bytes(grow), relocations(tw, grow), [helper, bindings[0]])
        second = apply(helper, tw.symbol_bytes(finish), relocations(tw, finish), bindings[1:])
        if first == prior["read_va"](image, t, grow[4]) and second == prior["read_va"](image, helper, finish[4]):
            options.append(dict(start=t, slots=sorted(reverse[t]), sha256=digest(first),
                                helper=helper, helper_sha256=digest(second)))
    # The parser's own slot and a second named growth call are established
    # by users outside the measured method. Their one intervening slot
    # points to a complete pair from the textwrap object.
    before = s[0]
    after, = {n for p, k, a, n in relocations(o, s) if p in (356, 531)}
    lo, = refs[9, before]
    hi, = refs[9, after]
    require(hi == lo+16 and links[lo] == 0x162cff0 and links[hi] in positions[after], "GOT bounds")
    chosen, = [q for item in options for q in item["slots"] if lo < q < hi]
    brackets = [dict(name=n, slot=q, address=links[q], sites=refs[9, n][q]) for n, q in ((before, lo), (after, hi))]
    options_all = sorted({q for item in options for q in item["slots"]})
    require(len(options_all) >= 2, "other placements")
    proof = dict(name=name, helper=callee, compiler_hashes=[digest(tw.symbol_bytes(f)) for f in (grow, finish)],
                 compiler_fields=[relocations(tw, f) for f in (grow, finish)], references=witnesses,
                 candidates=options, brackets=brackets, selected=chosen, other_slots=sorted(reverse[links[hi]]))
    return name, chosen, sorted(set(options_all)-{chosen}), proof


def parser_location(image, prior, o, ro, links):
    payload = o.section(235)
    (p, k, a, f), = o.rels(235)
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
    placement, runs = DROPS["resolve_runs"](hits, frames)
    (unit, fn), = hits[0x162cff0]
    grow, slot, other, proof = growth(image, prior, directory, unit, fn, all_frames, positions, refs, links, reverse)
    loc, others, data = parser_location(image, prior, unit, sections[".rodata"], links)
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        (o, s), = hits[v]
        unit, positions_here = placement[o]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if n == grow:
                q = slot
                evidence.append(dict(method="textwrap growth pair", alternatives=other))
            elif k == 2 and ref[2] == 235:
                q = loc
                evidence.append(dict(method="unique parser Location", alternatives=others))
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
                q, = refs[k, n]
                callers = refs[k, n][q]
                if (k, n) not in reference_ids:
                    reference_ids[k, n] = len(references)
                    references.append(dict(kind=k, name=n, address=q, sites=callers))
                alt = sorted(set(reverse[links[q]])-{q}) if k == 9 and q in links else []
                evidence.append(dict(method="disjoint compiler references", index=reference_ids[k, n], alternatives=alt))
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
                  compiler_runs=runs, growth_evidence=proof, location=data)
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
