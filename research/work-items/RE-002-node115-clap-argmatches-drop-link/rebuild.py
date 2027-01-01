"""Reconstruct clap ArgMatches and Box drops in node #115."""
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




DEFAULT = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-default-errors-link/rebuild.py"))
build, objects = DEFAULT["build"], DEFAULT["objects"]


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


def predict(seeds, inputs, units, frames, positions, hits, refs, body):
    selected, starts, roles, proof = {}, {}, {}, {"aliases": {}}
    cli = units["cli0"]

    def method(o, i):
        s, = [s for s in o.syms if s[2] == i and s[1] == 2]
        return s

    parent, box = sorted(seeds)
    for v, r in seeds.items():
        s = method(cli, r["section"])
        selected[v] = cli, s
        aliases = []
        for o, t in hits[v]:
            u, = [u for u, unit in units.items() if unit is o]
            require(s[0] == t[0] == r["source_symbol"] and relocations(o, t) == relocations(cli, s)
                    and o.symbol_bytes(t) == inputs[v], "equivalent COMDAT definitions")
            aliases.append(dict(unit=u, section=t[2]))
        require(len(aliases) == 2, "two equivalent exercise definitions")
        proof["aliases"][v] = aliases
    root, child = selected[parent][1], selected[box][1]
    require(positions[root[0]] == {parent} and "ArgMatches" in root[0] and
            "SubCommand" in child[0], "unique ArgMatches and named Box")
    starts[parent] = dict(method="unique archived ArgMatches section")

    # The two Box candidates only diverge in their local callers. The
    # compiler section order on both sides resolves the provisional start
    # without reading the entry or its parent's call.
    runs = []
    sequence = (63, 65, 67, 69, 72, 75)
    for v in sorted(positions[method(cli, sequence[0])[0]]):
        run = []
        for index in sequence:
            s = method(cli, index)
            if v not in positions[s[0]] or frames[v]["end"] != v+s[4]:
                break
            run.append(dict(section=index, start=v, symbol=s[0], length=s[4],
                            source_sha256=digest(cli.symbol_bytes(s)),
                            witness_sha256=digest(body(v)) if v not in seeds else None))
            v = (frames[v]["end"]+15) & ~15
        if len(run) == len(sequence):
            runs.append(run)
    run, = runs
    places = positions[child[0]]
    require(run[3]["start"] == box and len(places) == 2, "unique aligned drop group")
    proof["local_run"] = run
    starts[box] = dict(method="six aligned drop sections", candidates=sorted(places))
    arg_fields, box_fields = relocations(cli, root), relocations(cli, child)
    require((143, 4, -4, child[0]) in arg_fields and (32, 4, -4, root[0]) in box_fields,
            "reciprocal compiler references")
    roles[parent, 143] = box, dict(method="local Box in aligned group", alternatives=sorted(places-{box}))
    roles[box, 32] = parent, dict(method="unique ArgMatches")

    # Use the matching specialization from clap itself. The CLI
    # specialization has a different hash and instruction selection.
    # Two disjoint compiler callers establish the callee role.
    nested = units["clap13"]
    neighbor, sibling = method(nested, 87), method(nested, 84)
    cli_drop, local_drop = method(units["cli5"], 24), method(units["clap09"], 43)
    direct = (13, 4, -4)
    require(arg_fields[0] == (*direct, cli_drop[0]) and
            relocations(nested, neighbor)[0] == (*direct, local_drop[0]) and
            (33, 4, -4, local_drop[0]) in relocations(nested, sibling) and
            root[0].split("17h")[0] == neighbor[0].split("17h")[0] and
            nested.symbol_bytes(neighbor)[:25] == inputs[parent][:25], "ArgMatches field and RawTable call")
    require(cli_drop[0].split("17h")[0] == local_drop[0].split("17h")[0] and
            (cli_drop[4], local_drop[4]) == (381, 383) and not positions[cli_drop[0]], "distinct monomorphs")
    dest, = positions[local_drop[0]]
    sites = []
    for s, p in ((neighbor, 13), (sibling, 33)):
        site, = positions[s[0]]
        require((site, p) in refs[4, local_drop[0]][dest], "independent caller")
        sites.append(dict(start=site, offset=p, symbol=s[0], sha256=digest(body(site))))
    free, = refs[9, "_rjem_sdallocx"]
    alternatives = []
    for u, s in (("cli5", cli_drop), ("clap09", local_drop)):
        o = units[u]
        fs = relocations(o, s)
        require([(k, a, n) for p, k, a, n in fs] == [(9, -4, "_rjem_sdallocx")]*4,
                "RawTable allocator references")
        b = apply(dest, o.symbol_bytes(s), fs, [free]*4)
        wrong = sum(x != y for x, y in zip(b, body(dest)))+abs(len(b)-len(body(dest)))
        require((s == local_drop) == (wrong == 0), "alternate RawTable helper control")
        alternatives.append(dict(unit=u, section=s[2], symbol=s[0], fields=fs, length=len(b),
                                 linked_sha256=digest(b), mismatches=wrong))
    proof["raw_table"] = dict(address=dest, alternatives=alternatives, callers=sites,
                              matched_prefix=25, deallocate=free)
    roles[parent, 13] = dest, dict(method="ArgMatches drop from clap and matching RawTable body")
    return selected, starts, roles, proof


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    all_frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    frames = {v: fr for v, fr in all_frames.items() if RANGE[0] <= v < 0x1678000}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    definitions, units = objects(prior, directory)
    inputs = source_inputs(definitions, frames, seeds)
    archived = L["read_inputs"](base, frames, {v: r for v, r in seeds.items() if not r["new"]})
    require(all(inputs[v] == b for v, b in archived.items()), "historical compiler sources")
    # Restrict the census to this region, including indirect witnesses.
    def body(v):
        require(v not in seeds, "measured entry used as witness")
        return prior["read_va"](image, v, frames[v]["end"]-v)
    positions, hits, refs, witnesses = L["local_index"](frames, definitions, inputs, body)
    links = prior["PREV"]["relative_relocations"](image)
    selected, starts, roles, proof = predict(seeds, inputs, units, frames, positions, hits, refs, body)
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

    for v, (o, s, fs, slots, evidence, code) in plans.items():
        for i, (p, k, a, n) in enumerate(fs):
            if k not in (4, 9):
                continue
            alts = {q for obj, sym, fields, values, _, _ in plans.values()
                    for (_, kind, _, _), q in zip(fields, values) if k == kind}
            alts.update(evidence[i].get("alternatives", ()))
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
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((DEFAULT["HERE"] / "default.lock").read_bytes()),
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
