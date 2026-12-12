"""Rebuild node #115 clap map constructors and stable sort wrappers from slot order."""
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


def matching_body(image, prior, address, frames, o, s):
    # Check only instruction spans between compiler fields. The disjoint sort
    # call operands are excluded even from the disjoint witness index.
    raw = o.symbol_bytes(s)
    require(frames[address]["end"] == address+len(raw), "disjoint sort extent")
    start = 0
    for p, kind, a, n in sorted(relocations(o, s)):
        require(kind in (2, 4, 9) and start <= p and raw[p:p+4] == bytes(4), "disjoint sort field")
        if start < p:
            require(prior["read_va"](image, address+start, p-start) == raw[start:p], "instruction span")
        start = p+4
    if start < len(raw):
        require(prior["read_va"](image, address+start, len(raw)-start) == raw[start:], "instruction tail")
    return dict(start=address, section=s[2], length=len(raw), source_sha256=digest(raw),
                excluded_sites=[p for p, k, a, n in relocations(o, s)])


def predict(image, prior, seeds, frames, definitions, positions, hits, refs, body, links, reverse):
    callers = [v for v in sorted(seeds) if len(hits[v]) == 1]
    twins = sorted(set(seeds)-set(callers))
    require(len(callers) == len(twins) == 2 and all(len(hits[v]) == 2 for v in twins), "sort pairs")
    methods = {v: hits[v][0] for v in callers}
    third, = [(obj, f) for group in definitions.values() for obj, f in group
              if "14driftsort_main17h" in f[0] and f[4] == 287]
    third_addr, = [v for v in frames if ((frames[v]["end"]+15) & ~15) == twins[0]]
    third_slot, = reverse[third_addr]
    profiles = [matching_body(image, prior, third_addr, frames, *third)]
    proof = dict(groups=[], profiles=profiles, brackets=[])
    # The two preceding slots are independently named by different
    # stdout helpers. The next slot is used after both map callers.
    for j, suffix in enumerate(("5Write9write_all", "5Write5write")):
        (name, q), = [(n, q) for k, n in refs if k == 9 and "StdoutLock" in n and n.endswith(suffix)
                      for q in refs[k, n]]
        require(q == third_slot-32+8*j, "neighboring stdout slots")
        sites = refs[9, name][q]
        proof["brackets"].append(dict(name=name, slot=q, sites=sites, target=links[q]))
    other = []
    for v in sorted(frames):
        if not callers[1] < v < 0x1677380 or v == third_addr or v in seeds:
            continue
        b = body(v)
        for p in range(2, len(b)-3):
            if b[p-2:p] == b"\xff\x15" and v+p+4+struct.unpack_from("<i", b, p)[0] == third_slot:
                other.append((v, p))
    (after, offset), = other
    proof["brackets"].append(dict(name=third[1][0], slot=third_slot, sites=other, target=third_addr))
    before1, before2 = [min(v for v, p in row["sites"]) for row in proof["brackets"][:2]]
    require(before1 < before2 < callers[0] < callers[1] < after, "ordered surrounding references")

    # Assign named slots in caller order. The two drift bodies have
    # equal source bytes. Predict their order from compiler sections
    # in the pair immediately before the distinct third body.
    roles, mains, drift, quick = {}, [], [], []
    for i, v in enumerate(callers):
        o, s = methods[v]
        (p, name), = [(p, n) for p, k, a, n in relocations(o, s) if k == 9 and "14driftsort_main" in n]
        slot = third_slot-16+8*i
        dest = links[slot]
        (obj, fn), = definitions[name]
        require(dest == twins[i] and reverse[dest] == [slot] and positions[name] == set(twins) and
                (obj, fn) in hits[dest], "first encounter order")
        mains.append((obj, fn))
        methods[dest] = (obj, fn)
        roles[name] = slot, dict(method="ordered wrapper GOT", alternatives=[third_slot-8*(1+i)])
        proof["groups"].append(dict(caller=v, field=p, slot=slot, wrapper=dest, wrapper_symbol=name))
    proof["groups"].append(dict(caller=after, field=offset, slot=third_slot,
                                wrapper=third_addr, wrapper_symbol=third[1][0]))
    for obj, s in mains+[third]:
        n, = [n for p, k, a, n in relocations(obj, s) if k == 4 and "5drift4sort" in n]
        (o, d), = definitions[n]
        drift.append((o, d))
        label, = {n for p, k, a, n in relocations(o, d) if k == 9 and "9quicksort" in n}
        (q, f), = definitions[label]
        require(q == o, "drift unit")
        quick.append((q, f))
    require(len({o for o, d in drift}) == 1 and [s[2] for o, s in drift] == [38, 40, 36],
            "drift section roles")
    quick_slots = [third_slot+8*i for i in (1, 2, 3)]
    quick_addresses = [links[q] for q in quick_slots]
    require([frames[v]["end"]-v for v in quick_addresses] == [2720, 2720, 2965] and
            all(reverse[v] == [q] for v, q in zip(quick_addresses, quick_slots)), "quicksort GOT")
    cursor = min(quick_addresses)
    drift_addresses = []
    for o, d in reversed(drift):
        cursor -= (d[4]+15) & ~15
        drift_addresses.insert(0, cursor)
    require([s[4] for o, s in drift] == [1681, 1681, 1937], "drift family")
    for seq in (callers, [third_addr]+twins, drift_addresses+sorted(quick_addresses)):
        require(all((frames[v]["end"]+15) & ~15 == t for v, t in zip(seq, seq[1:])), "alignment")
    for i, group in enumerate(proof["groups"]):
        obj, d = drift[i]
        v = drift_addresses[i]
        profiles.extend((matching_body(image, prior, v, frames, obj, d),
                         matching_body(image, prior, quick_addresses[i], frames, *quick[i])))
        group.update(drift=v, drift_symbol=d[0], quick_slot=quick_slots[i],
                     quick=quick_addresses[i], quick_symbol=quick[i][1][0])
        if i != 2:
            roles[d[0]] = v, dict(method="ordered drift sections", alternatives=[drift_addresses[1-i]])
    return methods, roles, proof


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1]
              if r["section"] == ".text" and RANGE[0] <= r["start"] < 0x167a940}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    inputs = L["read_inputs"](base, frames, seeds)
    # Restrict the census to this region, including indirect witnesses.
    def body(v):
        require(v not in seeds and v in region, "excluded entry as witness")
        return prior["read_va"](image, v, frames[v]["end"]-v)
    definitions, _ = L["objects_by_name"](prior, directory)
    region = {v: f for v, f in frames.items() if v != 0x16712a0 and v < 0x1677380}
    positions, hits, refs, witnesses = L["local_index"](region, definitions, inputs, body)
    links = prior["PREV"]["relative_relocations"](image)
    helpers = runpy.run_path(str(base / "RE-002-node115-l1map-queue-cleanups-link/rebuild.py"))
    sections = {s["name"]: s for s in helpers["C"]["sections"](image)}
    got = sections[".got"]
    reverse = defaultdict(list)
    for q, t in links.items():
        if got["address"] <= q < got["address"]+got["size"]:
            reverse[t].append(q)
    choices, roles, proof = predict(image, prior, seeds, frames, definitions, positions, hits, refs,
                                    body, links, reverse)
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        o, s = choices[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if n in roles:
                q, detail = roles[n]
                evidence.append(detail.copy())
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
                  placement_evidence=proof)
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
