"""Rebuild clap help, string and hash methods from compiler sections."""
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


def help_roles(o, frames, hits, positions, body, links):
    # Neighboring source sections diverge later. Keep them out of coverage.
    methods = {s[2]: s for s in o.syms if s[1] == 2 and s[2] and s[4]}
    placed, results = {}, {}
    for i in (26, 23, 29, 37, 45):
        s = methods[i]
        raw = o.symbol_bytes(s)
        fields = relocations(o, s)
        excluded = {p+j for p, k, a, n in fields for j in range(4)}
        width = 96 if i in (26, 23, 29) else 48
        candidates = []
        for v in frames:
            if v in MEASURED or frames[v]["end"]-v < width:
                continue
            b = body(v)
            if all(b[j] == raw[j] for j in range(width) if j not in excluded):
                candidates.append(v)
        placed[i], = candidates
        results[i] = dict(unique_prefix=width, compared=width-sum(j < width for j in excluded))
    # Two unassigned FDEs lie among the first three identified write_args
    # and write_all_args addresses. Only one uses the same AnyArg::is_set
    # specialization that appears in the identified section 26.
    gaps = [v for v in frames if placed[26] < v < placed[29] and v != placed[23]]
    require(len(gaps) == 2, "write_args gaps")
    p, = [p for p, k, a, n in relocations(o, methods[26]) if k == 9 and "6is_set17h" in n]
    name, = [n for p, k, a, n in relocations(o, methods[26]) if k == 9 and "6is_set17h" in n]
    require(any(n == name for p, k, a, n in relocations(o, methods[17])) and
            not any(n == name for p, k, a, n in relocations(o, methods[20])), "is_set types")
    q = placed[26]+p+4+struct.unpack_from("<i", body(placed[26]), p)[0]
    require(links[q] in positions[name], "is_set GOT")
    loads = []
    for v in gaps:
        b = body(v)
        for j in range(3, len(b)-3):
            if (b[j-3] & 0xf8 == 0x48 and b[j-2] == 0x8b and b[j-1] & 0xc7 == 5 and
                    v+j+4+struct.unpack_from("<i", b, j)[0] == q):
                loads.append((v, j))
    (placed[17], site), = loads
    placed[20], = [v for v in gaps if v != placed[17]]
    results[17] = dict(gaps=gaps, linked_site=site, anchor=placed[26], anchor_site=p,
                       is_set_symbol=name, is_set_slot=q, destination=links[q])
    results[20] = dict(remaining_gap=True)
    for i, v in sorted(placed.items()):
        s = methods[i]
        raw, b = o.symbol_bytes(s), body(v)
        mismatch = [j for j, (x, y) in enumerate(zip(b, raw)) if x != y]
        excluded = {p+j for p, k, a, n in relocations(o, s) for j in range(4)}
        residual = [j for j in mismatch if j not in excluded]
        require(residual and not positions[s[0]], "helper is partial")
        results[i].update(address=v, symbol=s[0], source_length=len(raw), target_length=len(b),
                          source_sha256=digest(raw), target_sha256=digest(b), first_residual=residual[0],
                          raw_differences=len(mismatch)+abs(len(b)-len(raw)), credited=False)
    for i in (7, 9, 12, 16, 84):
        s = methods[i]
        if i in (12, 84):
            placed[i], = positions[s[0]]
            require((o, s) in hits[placed[i]], "local section")
    placed[7] = placed[12]-((methods[7][4]+15) & ~15)-((methods[9][4]+15) & ~15)
    placed[9] = (frames[placed[7]]["end"]+15) & ~15
    placed[16] = (frames[placed[12]]["end"]+15) & ~15
    for i in (7, 9, 16):
        require((o, methods[i]) in hits[placed[i]], "adjacent display sections")
    seq = [placed[i] for i in (7, 9, 12, 16, 26, 20, 23, 17, 29)] + [
        0x1645170, placed[37], 0x16462d0, placed[45]]
    require(all(((frames[a]["end"]+15) & ~15) == b for a, b in zip(seq, seq[1:])), "help chain")
    require((o, methods[34]) in hits[0x1645170] and (o, methods[40]) in hits[0x16462d0],
            "caller sections")
    return placed, dict(chain=seq, partial_helpers=results)


def data_roles(o, refs, definitions, image, ro, links, read):
    literals = image[ro["offset"]:ro["offset"]+ro["size"]]
    indexes = (113, 116, 117, 118, 119, 120, 121, 122, 123, 126, 129, 130, 131, 132, 133, 134, 135)
    blob = b"".join(o.section(i) for i in indexes)
    q = unique(literals, blob, ro["address"])
    data = dict(literals_start=q, literals_sha256=digest(blob), sections=[], merged={})
    result = {}
    for i in indexes:
        result[i] = q
        q += len(o.section(i))
    name = o.secs[100]["name"].split(".L")[-1]
    q, = refs[2, name]
    data["anchor"] = dict(address=q, symbol=name, sites=refs[2, name][q])
    for i in (100, 102, 106, 109, 111, 114, 124, 127, 136):
        payload = o.section(i)
        current = bytearray(read(image, q, len(payload)))
        for p, kind, addend, ref in o.rels(i):
            require(kind == 1 and q+p in links, "dynamic pointer")
            current[p:p+8] = bytes(8)
        require(payload == current, f"structured data {i}")
        if len(payload) == 24:
            (p, k, a, f), = o.rels(i)
            length = int.from_bytes(payload[8:16], "little")+1
            path = o.section(f[2])[f[3]+a:f[3]+a+length]
            require(p == 0 and len(path) == length and path.endswith(b"\0") and
                    read(image, links[q], length) == path, "Location path")
            if i in (111, 114, 136):
                require(path == (PREFIX + "/src/app/help.rs\0").encode(), "vendor prefix")
        result[i] = q
        data["sections"].append(dict(section=i, start=q, length=len(payload), sha256=digest(payload)))
        q += len(payload)

    members = {obj for rows in definitions.values() for obj, s in rows}
    pooled = {}
    for index, size in ((314, 2), (316, 4), (320, 8)):
        b = o.section(98)[index:index+size]
        if index == 320:
            pooled[index] = unique(literals, b, ro["address"])
            continue
        evidence = {}
        for obj in members:
            for s in obj.syms:
                if not s[2] or s[2] >= len(obj.secs) or s[4] != size:
                    continue
                n = symbol(obj, s)
                if obj.section(s[2])[s[3]:s[3]+size] == b and refs[2, n]:
                    t, = refs[2, n]
                    evidence[n] = dict(address=t, sites=refs[2, n][t])
        pooled[index], = {r["address"] for r in evidence.values()}
        require(read(image, pooled[index], size) == b, "merged format literal")
        data["merged"][index] = dict(sorted(evidence.items()))

    # Bound the aligned compiler constant pool between a unique merged
    # string and an independently referenced four-byte compiler constant.
    label, = {symbol(obj, s) for obj in members for s in obj.syms if s[2] == 246 and s[4] == 4 and
              obj.section(246)[s[3]:s[3]+4] == b"help"}
    hi, = refs[2, label]
    require(read(image, hi, 4) == b"help", "constant pool boundary")
    data["pool"] = dict(lo=pooled[320]+8, hi=hi, symbol=label, sites=refs[2, label][hi])
    return result, pooled, data


def vector(o, f, ro, image, limits):
    b = o.section(f[2])[f[3]:f[3]+16]
    require(len(b) == 16 and f[3] % 16 == 0, "compiler cst16")
    raw = image[ro["offset"]:ro["offset"]+ro["size"]]
    options, off = [], -1
    while (off := raw.find(b, off+1)) >= 0:
        q = ro["address"]+off
        if not q % 16:
            options.append(q)
    selected, = [q for q in options if limits["lo"] <= q < limits["hi"]]
    return selected, dict(method="bounded cst16", sha256=digest(b),
                          alternatives=[q for q in options if q != selected])


def jump_table(o, ro, image):
    rels = o.rels(42)
    require(o.section(42) == bytes(44) and len(rels) == 11, "help jump table")
    for j, (p, k, a, f) in enumerate(rels):
        require((p, k, f[2], f[3]) == (4*j, 2, 40, 0) and 0 <= a-p < len(o.section(40)), "table entry")
    raw = image[ro["offset"]:ro["offset"]+ro["size"]//4*4]
    v = 0x16462d0
    options = [ro["address"]+4*j for j, (d,) in enumerate(struct.iter_unpack("<i", raw))
               if ro["address"]+4*j+d == v+rels[0][2]]

    def encode(q):
        return b"".join(struct.pack("<i", v+a-p-q) for p, k, a, f in rels)

    q, = [x for x in options if raw[x-ro["address"]:x-ro["address"]+44] == encode(x)]
    return q, dict(start=q, candidates=options, addends=[a for p, k, a, f in rels],
                   sha256=digest(encode(q)))


MEASURED = {0x1645170, 0x16462d0, 0x1655020, 0x1669390}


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
    require(set(seeds) == MEASURED, "measured set")
    (help_obj, _), = hits[0x16462d0]
    code_roles, support = help_roles(help_obj, frames, hits, positions, body, links)
    ro = sections[".rodata"]
    addresses, pooled, data = data_roles(help_obj, refs, definitions, image, ro, links, prior["read_va"])
    table, support["jump_table"] = jump_table(help_obj, ro, image)
    census = base / "RE-002-node115-native-libs-wave3-tls-census/census.json"
    calloc, = [r for r in json.loads(census.read_bytes())["records"] if r["symbol"] == "_rjem_calloc"]
    require(digest(prior["read_va"](image, calloc["start"], calloc["end"]-calloc["start"])) ==
            calloc["target_body_sha256"], "native allocator")
    support["calloc"] = dict(start=calloc["start"], sha256=calloc["target_body_sha256"])
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        (o, s), = hits[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if k == 2 and o == help_obj and ref[2] == 42:
                q = table
                evidence.append(dict(method="ordered jump table", section=ref[2]))
            elif k == 2 and o == help_obj and ref[2] == 98 and ref[3] in pooled:
                q = pooled[ref[3]]
                evidence.append(dict(method="merged format literal", offset=ref[3]))
            elif k == 2 and ref[2] and o.secs[ref[2]]["name"] == ".rodata.cst16":
                q, proof = vector(o, ref, ro, image, data["pool"])
                evidence.append(proof)
            elif k == 2 and o == help_obj and ref[2] in addresses:
                q = addresses[ref[2]]
                evidence.append(dict(method="ordered source data", section=ref[2]))
            elif k in (2, 4) and o == help_obj and ref[2] in code_roles:
                q = code_roles[ref[2]]
                partial = ref[2] in support["partial_helpers"]
                options = ({code_roles[i] for i in (17, 20, 23, 26)} if ref[2] in (17, 20, 23, 26)
                           else positions[n])
                evidence.append(dict(method="partial helper" if partial else "local section",
                                     section=ref[2], alternatives=sorted(options-{q})))
            elif k == 9 and n == "_rjem_calloc":
                q, = reverse[calloc["start"]]
                evidence.append(dict(method="named native allocator", destination=calloc["start"]))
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
                  support=support, data=data)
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
