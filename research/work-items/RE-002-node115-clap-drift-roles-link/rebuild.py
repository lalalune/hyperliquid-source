"""Rebuild drift::sort sections and one driftsort_main wrapper in clap."""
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


SUPPORT = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-drop-and-btree-link/rebuild.py"))


def matching_body(image, prior, address, frames, o, s):
    # Check only instruction spans between compiler fields. The quicksort
    # call operands are excluded even from the disjoint witness index.
    raw = o.symbol_bytes(s)
    require(frames[address]["end"] == address+len(raw), "quicksort extent")
    start = 0
    for p, kind, a, n in sorted(relocations(o, s)):
        require(kind in (2, 4, 9) and start <= p and raw[p:p+4] == bytes(4), "quicksort field")
        if start < p:
            require(prior["read_va"](image, address+start, p-start) == raw[start:p], "instruction span")
        start = p+4
    if start < len(raw):
        require(prior["read_va"](image, address+start, len(raw)-start) == raw[start:], "instruction tail")
    return dict(start=address, section=s[2], length=len(raw), source_sha256=digest(raw),
                excluded_sites=[p for p, k, a, n in relocations(o, s)])


def roles(image, prior, frames, seeds, definitions, positions, hits, refs, links, reverse, body):
    names = {r["source_symbol"]: v for v, r in seeds.items()}
    leaf = {}
    for name, v in names.items():
        (o, s), = definitions[name]
        require(s[2] == seeds[v]["section"] and (o, s) in hits[v], "compiler symbol")
        leaf[v] = o, s
    ordered = []
    for v, (o, s) in leaf.items():
        if not seeds[v]["new"]:
            continue
        # BTreeMap::from_iter calls an otherwise ambiguous driftsort_main
        # through a named GOT slot. This in turn selects its drift helper.
        users = [(obj, sym, p, a) for group in definitions.values() for obj, sym in group
                 if "14driftsort_main17h" in sym[0] for p, k, a, n in relocations(obj, sym)
                 if k == 4 and n == s[0]]
        (obj, parent, site, add), = users
        slot, = refs[9, parent[0]]
        caller, = refs[9, parent[0]][slot]
        addr = links[slot]
        require((obj, parent) in hits[addr] and frames[addr]["end"] == addr+276, "sort parent")
        parent_raw = body(addr)
        dst = addr+site-add+struct.unpack_from("<i", parent_raw, site)[0]
        require(dst == v, "independent drift call")
        ordered.append(dict(caller=caller, main=addr, main_slot=slot, main_symbol=parent[0],
                            main_raw_sha256=digest(parent_raw), main_field=site,
                            drift=dst, drift_symbol=s[0]))
    ordered.sort(key=lambda r: r["caller"])
    main, = [v for v, (o, s) in leaf.items() if "14driftsort_main17h" in s[0]]
    third, = [v for v in leaf if v != main and not seeds[v]["new"]]
    third_slot, = reverse[main]
    ordered.append(dict(main=main, main_slot=third_slot, main_symbol=seeds[main]["source_symbol"],
                        drift=third, drift_symbol=seeds[third]["source_symbol"]))
    require(len(ordered) == 3 and all(row["main_slot"] == third_slot-16+j*8
                                     for j, row in enumerate(ordered)), "main GOT order")
    require(all(links[row["main_slot"]] == row["main"] for row in ordered), "main targets")
    # The three following GOT entries have a unique 2965-byte member.
    # Preserve first encounter order of the adjacent drift callers.
    # This predicts a different order than sorting the quicksort addresses.
    slots = [third_slot+8*k for k in (1, 2, 3)]
    destinations = [links[q] for q in slots]
    require([frames[v]["end"]-v for v in destinations] == [2720, 2720, 2965],
            "quicksort family")
    seq = [row["drift"] for row in ordered] + sorted(destinations)
    require(all(((frames[v]["end"]+15) & ~15) == t for v, t in zip(seq, seq[1:])), "drift run")
    by_name, profiles = {}, []
    for row, q, t in zip(ordered, slots, destinations):
        o, s = leaf[row["drift"]]
        name, = {n for p, k, a, n in relocations(o, s) if k == 9 and "9quicksort17h" in n}
        (obj, sym), = definitions[name]
        require(obj == o and reverse[t] == [q], "single quicksort slot")
        profiles.append(matching_body(image, prior, t, frames, obj, sym))
        by_name[name] = q
        row.update(quick_slot=q, quick=t, quick_symbol=name)
    require(profiles[0]["source_sha256"] == profiles[1]["source_sha256"], "quicksort aliases")
    # A previously matched 124-byte drop immediately precedes the
    # independently placed 287-byte wrapper in the same compiler unit.
    obj, sym = leaf[main]
    helper, = [n for p, k, a, n in relocations(obj, sym) if k == 4 and "drop_in_place" in n]
    previous, = [v for v in positions[helper] if ((frames[v]["end"]+15) & ~15) == main]
    require(any(o == obj and s[2] == 35 for o, s in hits[previous]), "local drop")
    require(main+288 == ordered[0]["main"] and ordered[0]["main"]+288 == ordered[1]["main"],
            "wrapper group")
    return leaf, by_name, slots, helper, previous, dict(ordered=ordered, profiles=profiles,
                                                       predecessor=previous)


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1]
              if r["section"] == ".text" and RANGE[0] <= r["start"] < 0x167a940}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    definitions, _ = L["objects_by_name"](prior, directory)
    inputs = SUPPORT["source_inputs"](definitions, frames, seeds)
    archived = L["read_inputs"](base, frames, {v: r for v, r in seeds.items() if not r["new"]})
    require(all(inputs[v] == b for v, b in archived.items()), "historical sources")
    # Restrict the census to this region, including indirect witnesses.
    def body(v):
        require(v not in seeds, "measured entry used as witness")
        return prior["read_va"](image, v, frames[v]["end"]-v)
    region = {v: f for v, f in frames.items() if v < 0x1678860}
    positions, hits, refs, witnesses = L["local_index"](region, definitions, inputs, body)
    links = prior["PREV"]["relative_relocations"](image)
    helpers = runpy.run_path(str(base / "RE-002-node115-l1map-queue-cleanups-link/rebuild.py"))
    sections = {s["name"]: s for s in helpers["C"]["sections"](image)}
    got = sections[".got"]
    reverse = defaultdict(list)
    for q, t in links.items():
        if got["address"] <= q < got["address"]+got["size"]:
            reverse[t].append(q)
    selected, by_name, quick, helper, prev, support = roles(
        image, prior, frames, seeds, definitions, positions, hits, refs, links, reverse, body)
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        o, s = selected[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if k == 9 and n in by_name:
                q = by_name[n]
                evidence.append(dict(method="ordered quicksort GOT", alternatives=[t for t in quick if t != q]))
            elif k == 4 and n == helper:
                q = prev
                evidence.append(dict(method="adjacent drop", alternatives=sorted(positions[n]-{q})))
            elif k == 9 and not refs[k, n] and len(definitions[n]) == 1 and len(positions[n]) == 1:
                t, = positions[n]
                q, = reverse[t]
                evidence.append(dict(method="unique GOT referent", destination=t))
            elif k in (2, 4) and len(definitions[n]) == 1 and len(positions[n]) == 1:
                q, = positions[n]
                method = "compiler section"
                evidence.append(dict(method=method, length=frames[q]["end"]-q))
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
        swapped = {}
        for label, role_order in (("swap_pair", [quick[1], quick[0], quick[2]]),
                                  ("by_address", sorted(quick, key=links.get))):
            changes = dict(zip(quick, role_order))
            alt = [changes.get(q, q) for q in slots]
            if alt == slots:
                continue
            wrong = apply(v, inputs[v], fields, alt)
            swapped[label] = sum(a != b for a, b in zip(target, wrong))
            require(swapped[label] > 0, "whole role alternative")
        require(controls and all(controls), "negative field control")
        unwind = prior["profile"](image, frames[v], o, s, links)
        if r["new"]:
            require(r["source"]["offset"] == len(sources), "source interval")
        records.append(dict(id=r["id"], start=v, length=len(code), end=v+len(code), source_symbol=symbol(o, s),
                            dependency=r["dependency"], source_sha256=digest(inputs[v]),
                            sha256=digest(code), offset=len(outputs), source_offset=len(sources),
                            fields=fields, bindings=slots, references=evidence,
                            before_raw_equal_bytes=sum(a == b for a, b in zip(inputs[v], target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            wrong_orders=swapped, new=r["new"], section=s[2],
                            source_candidates=len(hits[v]), unwind=unwind))
        outputs.extend(code)
        sources.extend(inputs[v])
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  sort_family=support)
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
    SUPPORT["check_registry"](args.registry or base.parent / "byte-windows.json",
                   json.loads(outputs["linked-comparison.json"])["records"])
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()
