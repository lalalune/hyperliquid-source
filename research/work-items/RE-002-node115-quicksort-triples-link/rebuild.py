"""Reconstruct Rust quicksort functions using separate drift and panic references."""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
D = runpy.run_path(str(HERE.parent / "RE-002-node115-driftsort-main-placement/rebuild.py"))
R, A, C, U, S, require, digest = [D[k] for k in ("R", "A", "C", "U", "S", "require", "digest")]
QUICK, DRIFT, SMALL, PIVOT = [R[k] for k in ("QUICK", "DRIFT", "SMALL", "PIVOT")]
GENERAL = SMALL + "31small_sort_general_with_scratch17h"


def inputs(deps, resolver):
    listing = (A["COLL"] / "census.json").read_bytes()
    archive = (A["COLL"] / "bodies.bin").read_bytes()
    rows = {r["start"]: r for r in json.loads(listing)["windows"] if r["source_symbol"].startswith(QUICK)}
    templates, payloads = {}, {}
    for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o.rcgu.o")):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF") or b"_ZN4core5slice4sort" not in data:
            continue
        chosen = {}
        for aliases, raw, geometry in C["object_functions_xindex"](data):
            for alias in aliases:
                symbol = S["symbol_name"](alias)
                if symbol.startswith((QUICK, SMALL, PIVOT)):
                    chosen[symbol] = raw, geometry, [S["symbol_name"](a) for a in aliases]
        if not chosen:
            continue
        named = A["names_by_function"](data, chosen)
        sections = R["local_sections"](data, {s for s, fs in named.items() if any(not f[3] for f in fs)})
        for symbol, refs in named.items():
            raw, geometry, aliases = chosen[symbol]
            fields = [(p, k, a, n or sections[symbol, p]) for p, k, a, n in refs]
            require([t[:3] for t in fields] == sorted(geometry) and symbol not in templates,
                    "compiler relocation geometry")
            for name in aliases:
                require(name not in templates, "duplicate compiler alias")
                templates[name] = raw, fields
        if any(n.startswith(QUICK) for n in named):
            obj = U["Object"](data)
            first = next(n for n in obj.functions if n.startswith(QUICK))
            for off, kind, add, ref in sorted(obj.fields[obj.functions[first]]):
                if kind != 2:
                    continue
                _, idx, start, size = ref
                raw = obj.section(idx)
                name = obj.sections[idx]
                require(add == -4 and not start and size in (0, len(raw)), "data reference")
                if name.startswith(".rodata"):
                    require(len(raw) == 9 and not obj.fields[idx], "error literal")
                    choices = []
                    at = resolver.ro.find(raw)
                    while at >= 0:
                        choices.append(resolver.ro_va + at)
                        at = resolver.ro.find(raw, at + 1)
                    source = digest(raw)
                else:
                    length, line, column = struct.unpack_from("<QII", raw, 8)
                    _, _, base, (_, file, pos, _) = obj.fields[idx][0]
                    source = obj.section(file)[base + pos:base + pos + length].decode()
                    require(source == R["PATH"] and line in (77, 71), "quicksort Location")
                    source += f":{line}:{column}"
                    choices = resolver.options(obj, 2, ref)
                require(choices, "missing static data")
                payloads[name] = dict(source=source, size=len(raw), candidates=choices)
    require(len(payloads) == 3 and len(rows) == 373, "quicksort cohort")
    for va, row in rows.items():
        raw, fields = templates[row["source_symbol"]]
        S["check_template"](row, raw, fields)
        start = row["source_body_offset"]
        require(row["dependency"] == "rust-core" and digest(raw) == row["source_body_sha256"] and
                raw == archive[start:start + len(raw)] and {n for _, k, _, n in fields if k == 2} == payloads.keys(),
                "compiler section or anonymous symbols")
    return rows, templates, payloads, dict(census_sha256=digest(listing), bodies_sha256=digest(archive))


def references(rows, payloads, slots, frames, body, fixed):
    measured = sorted(rows)
    by_slot = {}
    for va in measured:
        slot, = slots[va]
        by_slot[slot] = va
    names = {v: key for key, entry in payloads.items() for v in entry["candidates"]}
    candidates = set()
    for va, end in frames.items():
        if va in rows or not 400 <= end - va <= 16000:
            continue
        b = body(va)
        found, off = Counter(), -1
        while True:
            off = b.find(b"\xff\x15", off + 1)
            if off < 0 or off + 6 > len(b):
                break
            slot = va + off + 6 + struct.unpack_from("<i", b, off + 2)[0]
            if slot in by_slot:
                found[slot] += 1
        if 4 in found.values():
            candidates.add(va)
        first = bisect_left(measured, va - 65535)
        if first == len(measured) or measured[first] >= va + 65536:
            continue
        data, off = set(), -1
        while True:
            off = b.find(b"\x48\x8d", off + 1)
            if off < 0 or off + 7 > len(b):
                break
            if b[off + 2] & 0xc7 == 5:
                target = va + off + 7 + struct.unpack_from("<i", b, off + 3)[0]
                if target in names:
                    data.add(names[target])
        if data == payloads.keys():
            candidates.add(va)
    drift, anchors = {}, {}
    with tempfile.TemporaryDirectory() as tmp:
        for va, (_, indirect, loads) in D["disassemble"](candidates, body, Path(tmp)):
            for slot, calls in indirect.items():
                if len(calls) == 4 and slot in by_slot:
                    target = by_slot[slot]
                    require(target not in drift, "ambiguous reverse drift call")
                    drift[target] = dict(va=va, length=len(body(va)), sha256=digest(body(va)), slot=slot, calls=calls)
            matching = [(pc, names[address], address) for pc, address in loads if address in names]
            if {name for _, name, _ in matching} == payloads.keys():
                fmt, = indirect[fixed[R["FMT"]]]
                index, = indirect[fixed[R["INDEX"]]]
                require(len(matching) == 3 and matching[1][0] < fmt < matching[2][0] < index,
                        "panic reference order")
                anchors[va] = dict(length=len(body(va)), sha256=digest(body(va)), loads=matching,
                                   panic_fmt=fmt, slice_index_fail=index)
    require(drift.keys() == rows.keys(), "missing drift reference")
    return drift, anchors


def match_helpers(rows, templates, fixed, frames, body):
    by_size = defaultdict(list)
    for va, end in frames.items():
        if va not in rows:
            by_size[end - va].append(va)
    evidence, cache = {}, {}

    def resolve(name):
        if name in evidence:
            return evidence[name]["matches"]
        raw, fields = templates[name]
        remaining = {n for _, _, _, n in fields if n not in fixed}
        if name.startswith(PIVOT):
            primary, = remaining
            require(templates[primary] == templates[name] and sum(n == primary for _, _, _, n in fields) == 3,
                    "median recursion")
            nested = None
            options = [None]
        elif remaining:
            nested, = remaining
            require(name.startswith(GENERAL) and nested.startswith(SMALL), "network helper")
            options = sorted(resolve(nested))
        else:
            nested, options = None, [None]
        key = digest(raw), tuple(options), tuple((p,k,a,n if n in fixed else "_") for p,k,a,n in fields)
        if key not in cache:
            hits = {}
            for va in by_size[len(raw)]:
                target = body(va)
                prefix = fields[0][0] if fields else len(raw)
                if raw[:prefix] != target[:prefix]:
                    continue
                for choice in options:
                    bindings = {**fixed, name: va}
                    if nested:
                        bindings[nested] = choice
                    elif name.startswith(PIVOT):
                        bindings[primary] = va
                    linked = U["place"](raw, fields, va, bindings)
                    if linked == target:
                        require(va not in hits, "ambiguous nested helper")
                        hits[va] = dict(sha256=digest(linked), nested=choice)
            cache[key] = hits
        evidence[name] = dict(source_sha256=key[0], length=len(raw), fields=fields, nested=nested, matches=cache[key])
        return cache[key]

    for row in rows.values():
        for _, _, _, name in templates[row["source_symbol"]][1]:
            if name.startswith((GENERAL, PIVOT)):
                resolve(name)
    return evidence


def generate(deps):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "wrong node #115")
    read, _, fixed = S["index_node"](node)
    resolver = U["Resolver"](node, {}, read, fixed["_Unwind_Resume"])
    fixed.update(R["panic_bindings"](resolver.slots, read))
    rows, templates, payloads, sources = inputs(deps, resolver)
    text, = [s for s in C["sections"](node) if s["name"] == ".text"]
    delta = text["offset"] - text["address"]
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}
    ordered = sorted(frames)
    require(all(frames[a] <= b for a, b in zip(ordered, ordered[1:])), "FDE overlap")

    def body(va):
        return node[va + delta:frames[va] + delta]

    drift, anchors = references(rows, payloads, resolver.slots, frames, body, fixed)
    evidence = match_helpers(rows, templates, fixed, frames, body)
    proposals, deferred = {}, []
    for va, row in sorted(rows.items()):
        name = row["source_symbol"]
        raw, fields = templates[name]
        neighbors = sorted(w for w in anchors if abs(w - va) < 65536)
        require(neighbors, "no disjoint data witness")
        bindings = {**fixed, name: drift[va]["slot"]}
        for witness in neighbors:
            for _, ref, value in anchors[witness]["loads"]:
                require(bindings.setdefault(ref, value) == value, "inconsistent panic addresses")
        d, = [n for _, _, _, n in fields if n.startswith(DRIFT)]
        bindings[d] = drift[va]["va"]
        variable = [n for _, _, _, n in fields if n not in bindings]
        require(len(variable) == 2 and all(v in evidence for v in variable), "unresolved helper")
        choices = {n: sorted(w for w in evidence[n]["matches"] if abs(w - va) < 2**21) for n in variable}
        if not all(choices.values()):
            deferred.append(dict(id=row["id"], choices=choices, source_sha256=digest(raw)))
            continue
        proposals[va] = bindings, choices, neighbors
    outputs = {}
    for mode in ("linked", "finite"):
        archive, records, misses = bytearray(), [], []
        for va, (bindings, choices, neighbors) in proposals.items():
            if (mode == "linked") != all(len(values) == 1 for values in choices.values()):
                continue
            row = rows[va]
            name = row["source_symbol"]
            raw, fields = templates[name]

            def link(values):
                return U["place"](raw, fields, va, {**bindings, **dict(zip(choices, values))})

            trials = {values: link(values) for values in product(*choices.values())}
            target = read(row)
            hits = [values for values, linked in trials.items() if linked == target]
            if len(hits) != 1:
                deferred.append(dict(id=row["id"], choices=choices, source_sha256=digest(raw),
                                     trials=[(vs, digest(b)) for vs, b in trials.items()]))
                continue
            chosen, = hits
            code = trials[chosen]
            before = sum(a == b for a, b in zip(raw, target))
            solved = {**bindings, **dict(zip(choices, chosen))}
            wrong = U["place"](raw, fields, va, {**solved, name: fixed["memcmp"]})
            key, = [n for n in payloads if payloads[n]["source"].startswith(R["PATH"] + ":77:")]
            other = next(a for a in payloads[key]["candidates"] if a != solved[key])
            shifted = U["place"](raw, fields, va, {**solved, key: other})
            require(before == row["raw_equal_bytes"] < len(raw) and wrong != target and shifted != target
                    and len(set(trials.values())) == len(trials), "negative control")
            near = tuple(min(c, key=lambda addr: (abs(va - addr), addr)) for c in choices.values())
            if near != chosen:
                old = trials[near]
                misses.append(dict(id=row["id"], prediction=near, sha256=digest(old),
                                   mismatches=[i for i, (a, b) in enumerate(zip(old, target)) if a != b]))
            records.append(dict(id=row["id"], dependency=row["dependency"], source_symbol=name,
                                source_sha256=digest(raw), fields=fields, choices=choices,
                                bindings={k: v for k, v in solved.items() if k not in fixed},
                                witnesses=neighbors, trials=len(trials), trial_sha256=digest(b"".join(trials.values())),
                                offset=len(archive), length=len(raw), sha256=digest(code),
                                before_raw_equal_bytes=before, wrong_location=other,
                                wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target)),
                                wrong_location_mismatches=sum(a != b for a, b in zip(shifted, target))))
            archive.extend(code)
        report = dict(target_sha256=S["TARGET"], mode=mode, linked_sha256=digest(archive), bytes=len(archive),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                      baseline_misses=misses, records=records)
        if mode == "linked":
            report.update(inputs=sources, fixed_bindings=fixed, payloads=payloads, drift=drift,
                          helpers=evidence, witnesses=anchors)
        else:
            report.update(deferred=deferred, witness_report_sha256=digest(outputs["linked-comparison.json"]))
        outputs[mode + "-code.bin"] = bytes(archive)
        outputs[mode + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = generate(args.deps or C["rebuild_harness"](Path(tmp)))
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
