"""Rebuild clap parser, formatting, hashing and str::join_generic_copy sections."""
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


def data_roles(objects, image, sections, links, read, refs, seeds, definitions):
    ro = sections[".rodata"]
    literals = image[ro["offset"]:ro["offset"]+ro["size"]]
    parser, help_obj, options, join = [objects[v] for v in (0x162ea20, 0x1641570, 0x166e3c0, 0x1669ad0)]
    addresses = {}
    data = dict(anchored=[], runs=[], tables=[], bounds=[], merged={})

    def literal_run(o, indexes, prefix=b""):
        b = prefix + b"".join(o.section(i) for i in indexes)
        q = unique(literals, b, ro["address"])
        data["runs"].append(dict(start=q, length=len(b), sections=indexes, prefix=len(prefix),
                                 sha256=digest(b)))
        q += len(prefix)
        for i in indexes:
            addresses[o, i] = q
            q += len(o.section(i))

    # Independently repeated UTF-8 diagnostic in both literal clusters.
    utf = b"unexpected invalid UTF-8 code point"
    source = {obj for rows in definitions.values() for obj, _ in rows}
    require(any(obj.section(i) == utf for obj in source
                for i, t in enumerate(obj.secs) if t["name"].startswith(".rodata.")), "diagnostic")
    literal_run(parser, (259,), parser.section(229)+parser.section(245)+utf)
    literal_run(parser, (264, 265, 266, 267, 268))
    literal_run(help_obj, (117, 118, 119, 120, 121, 122, 123))
    literal_run(options, (163, 164, 167, 170, 175))
    literal_run(join, (187, 196), utf)

    # The neighboring literal run determines the position of the two
    # compiler jump tables. Check every entry using the PC32 equation.
    entry = addresses[join, 187]-len(utf)
    for v, i in ((0x1669f00, 93), (0x1669ad0, 98)):
        raw = bytearray(join.section(i))
        entry -= len(raw)
        rels = join.rels(i)
        require(len(rels) == 5 and raw == bytes(20), "join jump table")
        src = set()
        for p, k, a, ref in rels:
            src.add(ref[2])
            require(k == 2 and ref[3] == 0 and 0 <= a-p < seeds[v]["length"], "table relocation")
            struct.pack_into("<i", raw, p, v+a-entry-p)
        sec, = src
        require(join.secs[sec]["name"].startswith(".text.") and
                digest(join.section(sec)) == seeds[v]["source"]["body_sha256"] and
                read(image, entry, len(raw)) == raw, "whole jump table")
        addresses[join, i] = entry
        data["tables"].append(dict(start=entry, section=i, target=v,
                                    addends=[x[2] for x in rels], sha256=digest(raw)))

    def anchor(o, i):
        name = o.secs[i]["name"].removeprefix(".data.rel.ro.").removeprefix(".L")
        require(bool(refs[2, name]), f"anchor {name}")
        q, = refs[2, name]
        data["anchored"].append(dict(section=i, symbol=name, address=q, sites=refs[2, name][q]))
        return q

    def matches(o, i, q):
        payload = o.section(i)
        rels = o.rels(i)
        target = bytearray(read(image, q, len(payload)))
        for p, k, a, f in rels:
            if k != 1 or p+q not in links:
                return False
            target[p:p+8] = bytes(8)
        if target != payload:
            return False
        if len(payload) == 24:
            (p, k, a, ref), = rels
            length = int.from_bytes(payload[8:16], "little")+1
            pos = a+ref[3]
            path = o.section(ref[2])[pos:pos+length]
            return (p == 0 and len(path) == length and path.endswith(b"\0")
                    and read(image, links[q], length) == path)
        return True

    def bounded(o, indexes, end, start=None):
        q = end - sum(len(o.section(i)) for i in indexes)
        if start is not None:
            require(q == start, "bounded data start")
        for i in indexes:
            require(matches(o, i, q), f"data section {i}")
            addresses[o, i] = q
            data["bounds"].append(dict(section=i, start=q, length=len(o.section(i)),
                                       pointers=len(o.rels(i)), source_sha256=digest(o.section(i))))
            q += len(o.section(i))

    bounded(parser, (222,), anchor(parser, 224))
    bounded(parser, (237,), anchor(parser, 239), anchor(parser, 235)+24)
    bounded(parser, (241,), anchor(parser, 243), anchor(parser, 239)+248)
    bounded(help_obj, (100, 102, 106, 109), anchor(help_obj, 111))
    bounded(options, (165, 168), anchor(options, 171), anchor(options, 161)+24)

    def locations(o, i):
        (p, k, a, ref), = o.rels(i)
        payload = o.section(i)
        require((len(payload), p, k) == (24, 0, 1), "Location")
        n = int.from_bytes(payload[8:16], "little")+1
        path = o.section(ref[2])[a+ref[3]:a+ref[3]+n]
        address = unique(literals, path, ro["address"])
        return sorted(q for q, t in links.items() if t == address and matches(o, i, q))

    p, = locations(parser, 260)
    bounded(parser, (260,), p+24)
    # Repeated alloc/src/str.rs records are distinguished by the three
    # adjacent vtables of sizes 240, 432, 488 as encoded by the compiler.
    choices = locations(join, 194)
    sequence = (190, 192, 188, 194, 197)
    q, = [x for x in choices if all(matches(join, i, x+(j-3)*248)
                                    for j, i in enumerate(sequence[:3]))
          and matches(join, 197, x+24)]
    bounded(join, sequence, q+48)
    data["alloc_locations"] = choices
    return addresses, data


def constant(o, ref, image, sections, definitions, refs, data):
    i = ref[2]
    section = o.secs[i]["name"]
    require(section in (".rodata.str1.1", ".rodata.cst16"), "constant pool")
    width = ref[4] if section.endswith("str1.1") else 16
    b = o.section(i)[ref[3]:ref[3]+width]
    ro = sections[".rodata"]
    literals = image[ro["offset"]:ro["offset"]+ro["size"]]
    if b != b"\xc0\0":
        return unique(literals, b, ro["address"])
    # A pooled format string with many occurrences shares its address
    # with references to four separate symbols outside the measured FDEs.
    neighbors = {}
    for obj in {obj for rows in definitions.values() for obj, _ in rows}:
        for f in obj.syms:
            if not f[2] or f[2] >= len(obj.secs) or f[4] != 2:
                continue
            name = symbol(obj, f)
            if not name.removeprefix(".L").startswith("anon."):
                continue
            if obj.section(f[2])[f[3]:f[3]+2] == b and refs[2, name]:
                q, = refs[2, name]
                neighbors[name] = dict(address=q, sites=refs[2, name][q])
    require(len(neighbors) >= 3, "merged format string")
    q, = {x["address"] for x in neighbors.values()}
    require(image[q+ro["offset"]-ro["address"]:q+ro["offset"]-ro["address"]+len(b)] == b, "pool")
    data["merged"] = dict(sorted(neighbors.items()))
    return q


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
    objects = {v: hits[v][0][0] for v in seeds}
    addresses, data = data_roles(objects, image, sections, links, prior["read_va"], refs, seeds, definitions)
    used, references, reference_ids = set(), [], {}
    plans = {}
    for v in sorted(seeds):
        (o, s), = hits[v]
        fields = relocations(o, s)
        bindings, evidence = [], []
        for p, k, a, ref in o.rels(s[2]):
            n = symbol(o, ref)
            if k == 2 and (o, ref[2]) in addresses:
                q = addresses[o, ref[2]]
                evidence.append(dict(method="compiler data block", section=ref[2]))
            elif k == 2 and ref[2] and o.secs[ref[2]]["name"] in (".rodata.str1.1", ".rodata.cst16"):
                q = constant(o, ref, image, sections, definitions, refs, data)
                evidence.append(dict(method="constant pool", section=ref[2], offset=ref[3]))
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
        require(controls and all(controls), "negative field control")
        unwind = prior["profile"](image, frames[v], o, s, links)
        records.append(dict(id=r["id"], start=v, length=len(code), end=v+len(code), source_symbol=symbol(o, s),
                            dependency=r["dependency"], source_sha256=digest(inputs[v]),
                            sha256=digest(code), offset=len(outputs), source_offset=len(sources),
                            fields=fields, bindings=slots, references=evidence,
                            before_raw_equal_bytes=sum(a == b for a, b in zip(inputs[v], target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            unwind=unwind))
        outputs.extend(code)
        sources.extend(inputs[v])
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=references, witnesses={v: witnesses[v] for v in sorted(used)}, aliases={},
                  local_data=data)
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
