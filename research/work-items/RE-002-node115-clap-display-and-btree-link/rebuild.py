"""Rebuild clap formatting callers and paired BTreeMap drops for node #115."""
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


def predict(seeds, hits, definitions, positions, refs, frames, body, image, ro):
    roles = {}
    proof = dict(help=[], drops=[], formatters=[], literals={})
    objects = {o for rows in definitions.values() for o, s in rows}
    choices = {}

    # Recover the two caller identities via disjoint Help methods.
    # Their tails contain two calls at the same offsets from the end.
    targets = {0x1670550, 0x1670a90}
    methods = {s[0]: (o, s) for o, s in hits[min(targets)]}
    require(len(methods) == 2 and all(set(hits[v]) == set(methods.values()) for v in targets),
            "two map drops")
    for i, width in ((26, 96), (37, 48)):
        (o, s), = [(o, s) for o in objects for s in o.syms if s[1] == 2 and s[2] == i
                   and "4clap3app4help4Help" in s[0]]
        fields = relocations(o, s)
        excluded = {p+j for p, k, a, n in fields for j in range(4)}
        raw = o.symbol_bytes(s)
        v, = [v for v in frames if v not in seeds and frames[v]["end"]-v >= width and
              all(x == y or j in excluded for j, (x, y) in enumerate(zip(body(v)[:width], raw)))]
        b = body(v)
        calls, names, destinations = [], set(), set()
        shift = len(b)-len(raw)
        for p, k, a, n in fields:
            if n not in methods:
                continue
            j = p+shift
            require(k == 4 and a == -4 and raw[p-1] == 0xe8 and
                    all(raw[m] == b[m+shift] for m in range(p-6, p+8) if m not in excluded),
                    "same call context at fixed end offset")
            dest = v+j-a+struct.unpack_from("<i", b, j)[0]
            calls.append(dict(source_offset=p, helper_offset=j))
            names.add(n)
            destinations.add(dest)
        name, = names
        dest, = destinations
        require(len(calls) == 2 and dest in targets and dest not in choices, "two disjoint map callers")
        choices[dest] = methods[name]
        proof["help"].append(dict(helper=v, symbol=s[0], source_length=len(raw), length=len(b),
                                  unique_prefix=width, call_target=dest, method=name, calls=calls,
                                  source_sha256=digest(raw), sha256=digest(b), credited=False))

    # The two cleanup sections share the same shape. Their middle
    # PLT32 fields refer to different, uniquely placed helper sections.
    for o, s in methods.values():
        d, = [f for p, k, a, f in o.rels(s[2]) if p == 188 and k == 4]
        name = symbol(o, d)
        (obj, cleanup), = definitions[name]
        p, k, a, other = next(f for f in relocations(obj, cleanup) if f[0] == 66)
        where, = positions[other]
        options = sorted(positions[name])
        v, = [v for v in options if v+p-a+struct.unpack_from("<i", body(v), p)[0] == where]
        require(len(options) == 2 and k == 4 and len(body(v)) == 98, "cleanup pair")
        roles[name] = v, dict(method="cleanup callee", alternatives=sorted(set(options)-{v}))
        proof["drops"].append(dict(name=name, address=v, sha256=digest(body(v)), offset=p,
                                   callee=other, destination=where, alternatives=options))

    for start in (0x1654ac0, 0x1656900):
        (o, i), = {(o, s[2]) for o, s in hits[start]}
        names = sorted(s[0] for obj, s in hits[start])
        _, s = min(hits[start], key=lambda pair: pair[1][0])
        choices[start] = o, s
        n, = {n for p, k, a, n in relocations(o, s) if "4clap3fmt6Format" in n or
              "clap..fmt..Format" in n}
        (obj, fmt), = definitions[n]
        p, k, a, callee = next(t for t in relocations(obj, fmt) if t[0] == 36)
        where, = positions[callee]
        options = sorted(positions[n])
        v, = [v for v in options if v+p-a+struct.unpack_from("<i", body(v), p)[0] == where]
        require(len(options) == 5 and k == 2 and len(body(v)) == 75, "formatter group")
        roles[n] = v, dict(method="formatter callee", alternatives=sorted(set(options)-{v}))
        proof["formatters"].append(dict(caller=start, source_aliases=names, name=n, address=v,
                                        sha256=digest(body(v)), offset=p, callee=callee, destination=where,
                                        alternatives=options))

    # The shorter merged format string occurs many times as a suffix.
    # Retain disjoint references to complete symbols of exactly its size.
    literals = image[ro["offset"]:ro["offset"]+ro["size"]]
    for start in (0x1654ac0, 0x1656900):
        o, s = choices[start]
        (p, name), = [(p, n) for p, k, a, n in relocations(o, s) if p in (87, 219) and k == 2]
        def key(n):
            return n.removeprefix(".L").split(".llvm.")[0]
        payload, = {obj.section(f[2])[f[3]:f[3]+f[4]] for obj in objects for f in obj.syms
                    if f[2] and f[2] < len(obj.secs) and f[4] and key(symbol(obj, f)) == key(name)}
        if len(payload) == 2:
            anchors = {}
            for obj in objects:
                for f in obj.syms:
                    if not f[2] or f[2] >= len(obj.secs) or f[4] != len(payload):
                        continue
                    n = symbol(obj, f)
                    if obj.section(f[2])[f[3]:f[3]+f[4]] == payload and refs[2, n]:
                        q, = refs[2, n]
                        anchors[n] = dict(address=q, sites=refs[2, n][q])
            addr, = {r["address"] for r in anchors.values()}
            require(len(anchors) >= 2 and literals[addr-ro["address"]:addr-ro["address"]+2] == payload,
                    "merged formatter")
            proof["literals"][name] = dict(sorted(anchors.items()))
            roles[name] = addr, dict(method="merged format literal")
        else:
            addr = unique(literals, payload, ro["address"])
            roles[name] = addr, dict(method="unique format literal")
            proof["literals"][name] = dict(address=addr, sha256=digest(payload))
    return choices, roles, proof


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
    choices, roles, proof = predict(seeds, hits, definitions, positions, refs, frames, body,
                                    image, sections[".rodata"])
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
