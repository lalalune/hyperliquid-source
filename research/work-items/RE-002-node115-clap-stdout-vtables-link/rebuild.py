"""Rebuild clap stdout and formatting adapters from node #115 vtables."""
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


def predict(image, prior, directory, seeds, hits, positions, all_frames, frames, links):
    sections = {s["name"]: s for s in prior["PREV"]["sections"](image)}
    ro, got = sections[".rodata"], sections[".got"]
    raw = image[ro["offset"]:ro["offset"]+ro["size"]]

    def read(q, size):
        require(all(q+size <= v or v+r["length"] <= q for v, r in seeds.items()), "caller as witness")
        return prior["read_va"](image, q, size)

    choices, starts, roles = {}, {}, {}
    evidence = dict(tables={}, locations=[], compiler_matches=[])
    for v, r in seeds.items():
        (obj, sym), = [(o, s) for o, s in hits[v] if (s[0], s[2]) == (r["source_symbol"], r["section"])]
        choices[v] = obj, sym
        starts[v] = dict(method="complete FDE and compiler section")

    def bind(v, p, q, method, alternatives=()):
        roles[v, p] = q, dict(method=method, alternatives=sorted(set(alternatives)-{q}))

    # Identify each write_fmt through a compiler vtable with three
    # independently matched methods and a pointer back to the adapter.
    tables, duplicate_tables = {}, set()
    for v, r in seeds.items():
        if not r["new"]:
            continue
        obj, sym = choices[v]
        (p, k, a, f), = [x for x in obj.rels(sym[2]) if x[1] == 2]
        require((p, k, a) == (9, 2, -4), "write_fmt adapter")
        i = f[2]
        payload = obj.section(i)
        members = {j: symbol(obj, m) for j, kind, add, m in obj.rels(i) if kind == 1 and add == 0}
        require(len(payload) == 48 and sorted(members) == [0, 24, 32, 40] and members[40] == sym[0],
                "compiler methods")
        matches = []
        for field, destination in links.items():
            if destination != v:
                continue
            q = field-40
            if read(q, 48) == payload:
                duplicate_tables.add(q)
            if all(links.get(q+j) in positions[n] for j, n in members.items()):
                if read(q, 48) == payload:
                    matches.append(q)
        if i == 133:
            # Several String tables share the write_fmt function. Only
            # one drop lies between this unit's sections 85 and 90.
            local = []
            nearby = {((fr["end"]+15) & ~15): v for v, fr in frames.items()}
            for q in matches:
                t = links[q]
                lo, hi = nearby.get(t), (frames[t]["end"]+15) & ~15
                if (any(y == obj and f[2] == 85 for y, f in hits.get(lo, ())) and
                        any(y == obj and f[2] == 90 for y, f in hits.get(hi, ())) and
                        (frames[lo]["end"]+15) & ~15 == t):
                    local.append(q)
            q, = local
            evidence["drop_brackets"] = dict(options=sorted(matches), before=nearby[links[q]],
                                               target=links[q], after=(frames[links[q]]["end"]+15) & ~15)
        else:
            q, = matches
        tables[i] = q
        methods = [dict(offset=j, name=n, target=links[q+j], candidates=sorted(positions[n]))
                   for j, n in members.items()]
        evidence["tables"][i] = dict(address=q, methods=methods, source_sha256=digest(payload))
        starts[v] = dict(method="vtable back pointer", table=q, offset=40)
    evidence["reverse_tables"] = sorted(duplicate_tables)
    for v, (o, s) in choices.items():
        if seeds[v]["new"]:
            bind(v, 9, tables[next(f[2] for p, k, a, f in o.rels(s[2]) if k == 2)], "vtable back pointer", duplicate_tables)

    fmt, flush = 0x1657e50, 0x166aa00
    o, s = choices[fmt]
    left, right = 0x1657d70, 0x1657ee0
    require(any(obj == o and sym[2] == 73 for obj, sym in hits[left]) and
            any(obj == o and sym[2] == 82 for obj, sym in hits[right]) and
            (frames[left]["end"]+15) & ~15 == fmt and (frames[fmt]["end"]+15) & ~15 == right,
            "formatting unit neighbors")
    starts[fmt] = dict(method="adjacent compiler unit", neighbors=[left, right])
    u, fn = choices[flush]
    method, = [t for t in u.syms if t[2] == 11 and t[1] == 2]
    require(relocations(o, s) == relocations(u, method) and o.symbol_bytes(s) == u.symbol_bytes(method),
            "default_write_fmt alias")
    bind(fmt, 27, tables[93], "default adapter", tables.values())

    def matches(payload):
        q = -1
        while (q := raw.find(payload, q+1)) >= 0:
            yield ro["address"]+q

    def locations(obj, i):
        b = obj.section(i)
        (off, k, a, f), = obj.rels(i)
        size = int.from_bytes(b[8:16], "little")+1
        path = obj.section(f[2])[f[3]+a:f[3]+a+size]
        require((off, k, b[:8], len(b)) == (0, 1, bytes(8), 24) and path.endswith(b"\0"), "Location")
        base = unique(raw, path, ro["address"])
        options = sorted(q for q, target in links.items() if target == base and read(q+8, 16) == b[8:])
        line, column = struct.unpack_from("<II", b, 16)
        evidence["locations"].append(dict(section=i, path=path[:-1].decode(), address=base,
                                          line=line, column=column, options=options))
        return options

    # The two vtables bracket a single Location. A 24-byte error
    # constant follows the second vtable and points to the second
    # half of a unique run of two otherwise repeated messages.
    message = u.section(95)+u.section(100)
    first = unique(raw, message, ro["address"])
    second = first+len(u.section(95))
    candidates = locations(u, 96)
    middle = tables[98]+48
    require(middle in candidates and middle+24 == tables[93], "bracketed Location")
    bind(fmt, 86, first, "adjacent messages", matches(u.section(95)))
    bind(fmt, 93, middle, "bracketed Location", candidates)
    q = tables[93]+48
    (j, k, a, f), = u.rels(101)
    require((j, k, a, f[2]) == (0, 1, 0, 100) and links[q] == second and
            read(q, 24) == u.section(101), "buffer failure")
    bind(flush, 56, q, "buffer failure record", [middle])
    evidence["messages"] = dict(first=first, second=second, sha256=digest(message), record=q)

    # Resolve the four switch entries from the compiler's addends and
    # the known caller base. No instruction operand is consumed.
    fields = u.rels(24)
    require(len(fields) == 4 and u.section(24) == bytes(16), "jump table")
    dest = []
    for i, (p, k, a, f) in enumerate(fields):
        require((p, k, f[2]) == (4*i, 2, fn[2]) and 0 <= a-p < fn[4], "jump table member")
        dest.append(flush+a-p)
    options = [ro["address"]+4*j for j, (d,) in enumerate(struct.iter_unpack("<i", raw[:len(raw)//4*4]))
               if ro["address"]+4*j+d == dest[0]]
    q, = [t for t in options if read(t, 16) == struct.pack("<iiii", *(x-t for x in dest))]
    bind(flush, 49, q, "four-entry switch", options)
    evidence["jump_table"] = dict(address=q, options=options, destinations=dest)

    file, = sorted(directory.glob("w5_cli*.std-*.rcgu.o"))
    std = prior["NAME"]["Object"](file.read_bytes())
    imports = {p: n for p, k, a, n in relocations(u, fn)}
    disjoint = {}
    for site in (42, 401):
        name = imports[site]
        sym, = [s for s in std.syms if s[0] == name and s[1] == 2]
        b = std.symbol_bytes(sym)
        fs = relocations(std, sym)
        candidates = []
        for t, frame in all_frames.items():
            if frame["end"]-t != len(b) or t in seeds:
                continue
            z = read(t, len(b))
            addresses = [t+p-a+struct.unpack_from("<i", z, p)[0] for p, k, a, n in fs]
            if apply(t, b, fs, addresses) == z:
                candidates.append((t, addresses))
        (t, addresses), = candidates
        slot, = [q for q, target in links.items() if target == t and got["address"] <= q < got["address"]+got["size"]]
        bind(flush, site, slot, "unique std section and slot")
        for (p, k, a, n), val in zip(fs, addresses):
            if n == imports[366]:
                disjoint[n] = val
        evidence["compiler_matches"].append(dict(start=t, slot=slot, length=len(b), symbol=name,
                                                   source_sha256=digest(b), sha256=digest(read(t, len(b))),
                                                   fields=fs, bindings=addresses))
    for p in (345, 366):
        f, = [f for f in std.syms if f[0] == imports[p] and f[2] and f[4] == 24]
        opts = locations(std, f[2])
        if p == 345:
            q, = opts
        else:
            q = disjoint[imports[p]]
            require(q in opts, "BufGuard Location")
        bind(flush, p, q, "sysroot Location", opts)
    return choices, starts, roles, evidence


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
    selected, starts, roles, proof = predict(image, prior, directory, seeds, hits,
                                             positions, all_frames, frames, links)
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
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  vtable_evidence=proof)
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
