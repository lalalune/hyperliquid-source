"""Rebuild node #115 clap rehash and removal using distinct panic records."""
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


def location(o, i, read, links, data, ro):
    payload = o.section(i)
    (p, k, a, f), = o.rels(i)
    size = int.from_bytes(payload[8:16], "little")+1
    raw = o.section(f[2])[f[3]+a:f[3]+a+size]
    require((p, k, payload[:8]) == (0, 1, bytes(8)) and len(raw) == size and
            raw.endswith(b"\0") and len(payload) == 24, "Location")
    path = unique(data, raw, ro["address"])
    q, = [q for q, t in links.items() if t == path and read(q+8, 16) == payload[8:]]
    line, column = struct.unpack_from("<II", payload, 16)
    return q, dict(path=raw[:-1].decode(), path_address=path, line=line, column=column, address=q)


def predict(prior, directory, seeds, hits, refs, all_frames, image, ro, links, reverse):
    data = image[ro["offset"]:ro["offset"]+ro["size"]]

    def read(q, size):
        require(all(q+size <= v or v+r["length"] <= q for v, r in seeds.items()), "caller as witness")
        return prior["read_va"](image, q, size)

    def member(crate):
        file, = directory.glob(f"w5_cli*.{crate}-*.rcgu.o")
        return prior["NAME"]["Object"](file.read_bytes())

    def binding(v, name, q, method, alternatives=()):
        bindings[v, name] = q, dict(method=method, alternatives=sorted(set(alternatives)-{q}))

    bindings, evidence = {}, {}
    reserve = 0x16663d0
    (o, s), = hits[reserve]
    h = member("hashbrown")
    method, = [f for f in h.syms if f[2] == 3 and f[1] == 2]
    raw = h.symbol_bytes(method)[11:]
    fields = [(p-11, k, a, n) for p, k, a, n in relocations(h, method)]
    require(len(raw) == 25 and fields == [(p-1750, k, a, n) for p, k, a, n in relocations(o, s)
                                         if 1750 <= p < 1775] and raw == o.symbol_bytes(s)[1750:1775],
            "inlined capacity overflow path")
    loc, detail = location(h, 9, read, links, data, ro)
    fmt, where, panic = [n for p, k, a, n in fields]
    slot, = refs[9, panic]
    literal = h.section(7)
    options, pos = [], -1
    while (pos := data.find(literal, pos+1)) >= 0:
        options.append(ro["address"]+pos)
    require(len(options) == 7, "overflow strings")
    witnesses = []
    # This disjoint region ends well before both measured FDEs. The
    # compiler panic call and Location must agree at every retained site.
    for v, fr in sorted(all_frames.items()):
        if not 0x1430000 <= v < 0x1460000:
            continue
        b = read(v, fr["end"]-v)
        j = -1
        while (j := b.find(raw[:3], j+1)) >= 0:
            if j+len(raw) > len(b):
                continue
            q = v+j+7+struct.unpack_from("<i", b, j+3)[0]
            if q in options and apply(v+j, raw, fields, [q, loc, slot]) == b[j:j+len(raw)]:
                witnesses.append(dict(start=v, offset=j, address=q, sha256=digest(b)))
    address, = {item["address"] for item in witnesses}
    require(len({item["start"] for item in witnesses}) >= 3, "independent capacity references")
    binding(reserve, fmt, address, "disjoint capacity references", options)
    binding(reserve, where, loc, "unique hashbrown Location")
    evidence["capacity"] = dict(symbol=symbol(h, method), source_sha256=digest(raw), fields=fields,
                                location=detail, references=witnesses, slot=slot, panic_sites=refs[9, panic][slot])
    f, = {f for p, k, a, f in o.rels(s[2]) if symbol(o, f).endswith("CPI23_0")}
    vector = o.section(f[2])[f[3]:f[3]+16]
    require(vector == bytes([0x80])*16 and f[3] % 16 == 0, "empty bucket mask")
    binding(reserve, symbol(o, f), unique(data, vector, ro["address"]), "unique cst16")

    matcher = 0x1668200
    (o, s), = hits[matcher]
    name, = {n for p, k, a, n in relocations(o, s) if n.endswith("6remove13assert_failed")}
    alloc = member("alloc")
    method, = [f for f in alloc.syms if f[0] == name and f[1] == 2]
    b = alloc.symbol_bytes(method)
    fs = relocations(alloc, method)
    require(len(b) == 61 and [k for p, k, a, n in fs] == [9, 2, 9] and fs[2][3] == panic,
            "remove assertion helper")
    f = alloc.rels(method[2])[1][3]
    text = alloc.section(f[2])[f[3]:f[3]+f[4]]
    msg = unique(data, text, ro["address"])
    candidates, good = [], []
    for v, fr in sorted(all_frames.items()):
        if fr["end"]-v != len(b):
            continue
        z = read(v, len(b))
        addresses = [v+p-a+struct.unpack_from("<i", z, p)[0] for p, k, a, n in fs]
        if apply(v, b, fs, addresses) != z or addresses[2] != slot:
            continue
        candidates.append(dict(start=v, slots=sorted(reverse[v]), bindings=addresses, sha256=digest(z)))
        if addresses[1] == msg:
            good.append(v)
    dest, = good
    got, = reverse[dest]
    require(len(candidates) == 3, "three same-shape assertion helpers")
    binding(matcher, name, got, "named assertion format", [q for c in candidates for q in c["slots"]])
    item, = [f for p, k, a, f in o.rels(s[2]) if k == 2 and f[2] == 168]
    loc, place = location(o, item[2], read, links, data, ro)
    binding(matcher, symbol(o, item), loc, "unique clap Location")
    evidence["remove"] = dict(symbol=name, source_sha256=digest(b), fields=fs, candidates=candidates,
                              message_address=msg, message_sha256=digest(text), destination=dest, location=place)
    return bindings, evidence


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
    roles, proof = predict(prior, directory, seeds, hits, refs, all_frames, image,
                           sections[".rodata"], links, reverse)
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        (o, s), = hits[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if (v, n) in roles:
                q, item = roles[v, n]
                evidence.append(item.copy())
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
                  panic_evidence=proof)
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
