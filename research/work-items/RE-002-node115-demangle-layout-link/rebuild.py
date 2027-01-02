"""Place Rust demangler calls from the compiler's packed literal and section order."""
import argparse
from collections import defaultdict
from itertools import product
import json
import mmap
from pathlib import Path
import re
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
T = runpy.run_path(str(HERE.parent / "RE-002-node115-sysroot-thin-link/rebuild.py"))
U, S, C, require, digest = [T[k] for k in ("U", "S", "C", "require", "digest")]
WAVE = "RE-001-node115-wave20-unattributed-b-census"
OWNERS = {0x5c491f4, 0x5c4a18b}
CLOSURES = (0x5c47e7f, 0x5c47f6d)


def label(o, ref):
    n = ref[0] or o.sections[ref[1]].removeprefix(".text.").removeprefix("unlikely.").removeprefix("cold.")
    return T["canonical"](n)


class Resolver(U["Resolver"]):
    def verify_anchor(self, n):
        _, r = self.anchors[n]
        if r["start"] in self.internal:
            self.assigned[n] = r["start"]
            return r["start"]
        return super().verify_anchor(n)


def source(root, deps, thin, earlier):
    paths = list(sorted(deps.glob("*hl_w12_coll*rustc_demangle*.rcgu.o.rcgu.o")))
    require(len(paths) == 1, "demangler object")
    blob = paths[0].read_bytes()
    obj = U["Object"](blob)
    functions = {T["canonical"](name): i for name, i in obj.functions.items()}
    names = {i: n for n, i in functions.items()}
    meta = dict(object_sha256=digest(blob))
    rows = {}
    deferred = set(earlier["deferred"])
    for r in thin["records"]:
        if "rustc_demangle" not in r["cgu"]:
            continue
        v = r["start"]
        name = T["canonical"](r["symbol"])
        i = functions[name]
        raw, refs = obj.section(i), sorted(obj.fields[i])
        geo = [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]]
        require(digest(raw) == r["source_body_sha256"] and [f[:3] for f in refs] == geo, "original ThinLTO object")
        identifier = f"node115-thinlto-{v:x}"
        if identifier in deferred:
            rows[v] = dict(r, id=identifier), i, name
    require(len(rows) == 31 and OWNERS <= rows.keys(), "prior exclusions")

    packet = root / WAVE
    listing, bodies = [(packet / n).read_bytes() for n in ("windows.json", "bodies.bin")]
    wave = json.loads(listing)
    require(wave["target_sha256"] == S["TARGET"] and digest(bodies) == wave["bodies_bin_sha256"], "Wave 20 input")
    meta.update(wave_windows_sha256=digest(listing), wave_bodies_sha256=digest(bodies))
    # The two closure sections between the registered neighbors have the same unlinked bytes.
    left, right = 0x5c47e09, 0x5c4805b
    order = sorted(names)
    start = order.index(rows[left][1])
    first, second = order[start+1:start+3]
    require(order[start+3] == rows[right][1] and obj.section(first) == obj.section(second), "closure block")
    position = rows[left][0]["end"]
    for v, i in zip(CLOSURES, (first, second)):
        (w, r), = [(w, r) for w, r in zip(wave["windows"], wave["records"], strict=True) if w["start"] == v]
        name = names[i]
        raw, refs = obj.section(i), sorted(obj.fields[i])
        original = bodies[r["source_offset"]:r["source_offset"] + w["end"]-v]
        require(position == v and obj.sh[i][8] == 1 and "13print_backref" in name and
                w["source"]["body_sha256"] == r["source_body_sha256"] == digest(raw) and raw == original and
                [f[:3] for f in refs] == [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]],
                "ordered Wave 20 closure")
        rows[v] = w, i, name
        position += len(raw)
    require(position == right, "upper closure boundary")
    meta.update(section_order=[dict(start=v, section=rows[v][1], symbol=rows[v][2])
                               for v in [left, *CLOSURES, right]])
    return obj, dict(sorted(rows.items())), meta


def literals(o, resolver):
    # Ordinary retained read-only sections up through anonymous number 82 have alignment one.
    group = []
    for i, n in enumerate(o.sections):
        hit = re.fullmatch(r"[.]rodata[.][.]Lanon[.]([a-f0-9]+)[.](\d+)", n)
        if hit and int(hit[2]) <= 82:
            require(o.sh[i][8] == 1 and not o.fields[i], "alignment or data relocation")
            group.append((i, hit[1], int(hit[2])))
    require(len({h for i, h, j in group}) == 1 and len(group) == 46, "literal cohort")
    packed = b"".join(o.section(i) for i, h, j in group)
    require(len(packed) == 271 and resolver.ro.count(packed) == 1, "unique packed literal sequence")
    start = resolver.ro_va + resolver.ro.index(packed)
    result, parts, at = {}, [], start
    for i, h, j in group:
        raw = o.section(i)
        result[i] = at
        parts.append(dict(section=i, ordinal=j, address=at, length=len(raw), sha256=digest(raw)))
        at += len(raw)
    return result, dict(base=start, length=len(packed), sha256=digest(packed), sections=parts)


def witnesses(o, rows, read):
    result, reports = defaultdict(set), {}
    for v in sorted(OWNERS):
        w, i, symbol = rows[v]
        raw, original = o.section(i), read(w)
        require(digest(original) == w["target_body_sha256"] and
                C["compare"](raw, original, w["relocations"])["relocation_qualified"], "witness section")
        sites = []
        for p, k, a, ref in sorted(o.fields[i]):
            name = label(o, ref)
            if not name.endswith(("8Searcher4next", "16slice_error_fail", "3impyNtB9_7Display3fmt", "a506d5.42")):
                continue
            addr = v + p - a + struct.unpack_from("<i", original, p)[0]
            result[k, name].add(addr)
            sites.append(dict(symbol=name, offset=p, kind=k, addend=a, address=addr))
        reports[v] = dict(symbol=symbol, length=len(raw), source_sha256=digest(raw),
                          sha256=digest(original), sites=sites)
    require(len(result) == 4 and all(len(values) == 1 for values in result.values()), "shared references")
    return {key: next(iter(values)) for key, values in result.items()}, reports


def select(o, k, ref, packed, addresses, observed, resolver):
    n = label(o, ref)
    if k == 2 and ref[1] in packed:
        return [packed[ref[1]]+ref[2]], "packed data"
    if k == 4 and n in addresses:
        return [addresses[n]], "object order or census start"
    if k == 2 and o.sections[ref[1]] == ".rodata.cst4" and ref[3] == 4:
        needle = o.section(ref[1])[ref[2]:ref[2]+4]
        at = resolver.ro.find(needle)
        hits = []
        while at >= 0:
            hits.append(resolver.ro_va+at)
            at = resolver.ro.find(needle, at+1)
        if len(hits) <= 24:
            return hits, "four-byte constant"
    choices = T["options"](resolver, o, k, ref)
    if len(choices) != 1 and (k, n) in observed:
        q = observed[k, n]
        require(not choices or q in choices, "conflicting shared reference")
        return [q], "other caller"
    return choices, "import, anchor or data"


def generate(root, deps, node):
    require(digest(node) == S["TARGET"], "node #115")
    earlier = (T["HERE"] / "linked-comparison.json").read_bytes()
    prior = json.loads(earlier)
    std, thin = [(U[k] / "census.json").read_bytes() for k in ("STD", "THIN")]
    require(prior["target_sha256"] == S["TARGET"] and prior["census_sha256"] == digest(thin) and
            prior["sysroot_sha256"] == digest(std), "earlier ThinLTO inputs")
    std, thin = json.loads(std), json.loads(thin)
    o, rows, meta = source(root, deps, thin, prior)
    text, = [s for s in C["sections"](node) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}
    require(all(frames[v] == w["end"] == v + len(o.section(i)) for v, (w, i, n) in rows.items()), "FDE extents")

    def read(w):
        return node[w["start"]+shift:w["end"]+shift]

    anchors = U["anchor_table"](std, thin)
    for r in std["records"]:
        for alias in r.get("identical_sources", []):
            anchors.setdefault(alias["symbol"], (U["STD"], r))
    resolver = Resolver(node, anchors, read, None)
    resolver.internal, resolver.assigned = set(rows), {}
    packed, data = literals(o, resolver)
    observed, owners = witnesses(o, rows, read)
    addresses = {n: v for v, (w, i, n) in rows.items()}
    deferred, prepared = [], {}
    for v, (w, i, n) in rows.items():
        if v in OWNERS:
            continue
        options, fields, details = {}, [], []
        original = o.section(i)
        for p, k, a, ref in sorted(o.fields[i]):
            key = k, ref
            if key not in options:
                choices, method = select(o, k, ref, packed, addresses, observed, resolver)
                if any(q is None for q in choices):
                    choices = []
                options[key] = len(details)
                details.append(dict(symbol=label(o, ref), section=ref[1], method=method, choices=choices))
            require(k in (2, 4, 9) and original[p:p+4] == bytes(4), "source field")
            fields.append((p, k, a, options[key]))
        if not all(len(t["choices"]) == 1 or t["method"] == "four-byte constant" and
                   len(t["choices"]) == 24 for t in details):
            deferred.append(dict(id=w["id"], unresolved=[t for t in details if len(t["choices"]) != 1]))
            continue
        prepared[v] = original, fields, details
    require(set(prepared).isdisjoint(OWNERS) and len(prepared) == 22, "complete cohort")
    results = {mode: (bytearray(), []) for mode in ("linked", "finite")}
    for v, (raw, fields, details) in prepared.items():
        w, i, name = rows[v]
        trials = {U["place"](raw, fields, v, opts): opts for opts in product(*(t["choices"] for t in details))}
        target = read(w)
        require(target in trials and digest(target) == w["target_body_sha256"], "raw mismatch " + w["id"])
        bindings = trials[target]
        linked = U["place"](raw, fields, v, bindings)
        wrong = []
        for j in range(len(bindings)):
            alt = list(bindings)
            alt[j] += 8
            control = U["place"](raw, fields, v, alt)
            wrong.append(sum(a != b for a, b in zip(control, target)))
        require(linked == target and all(wrong), "raw comparison or control")
        mode = "linked" if len(trials) == 1 else "finite"
        code, records = results[mode]
        records.append(dict(id=w["id"], dependency=w["dependency"], source_symbol=name, fields=fields,
                            source_sha256=digest(raw), offset=len(code), length=len(raw), sha256=digest(linked),
                            references=details, binding=bindings, candidate_count=len(trials),
                            before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                            wrong_binding_mismatches=wrong[0], wrong_per_reference=wrong))
        code.extend(linked)
    outputs = {}
    for mode, (code, records) in results.items():
        report = dict(mode=mode, target_sha256=S["TARGET"], linked_sha256=digest(code), bytes=len(code),
                      raw_equal_before=sum(x["before_raw_equal_bytes"] for x in records), records=records)
        if mode == "linked":
            report.update(earlier_sha256=digest(earlier), inputs=meta, literals=data,
                          internal_anchors=resolver.assigned, external_anchors=resolver.used,
                          witnesses=owners, deferred=deferred)
        else:
            report["witness_report_sha256"] = digest(outputs["linked-comparison.json"])
        outputs[mode+"-code.bin"] = bytes(code)
        outputs[mode+"-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, S["NODE"].open("rb") as fh:
        deps = args.deps or C["rebuild_harness"](Path(tmp))
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as node:
            result = generate(args.evidence_root.resolve(), deps.resolve(), node)
    for name, data in result.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()
