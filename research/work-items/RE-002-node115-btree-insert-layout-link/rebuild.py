"""Resolve remaining Rust VacantEntry calls from separate BTree node layouts."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
EARLIER = HERE.parent / "RE-002-node115-btree-entry-link"
E = runpy.run_path(str(EARLIER / "rebuild.py"))
L = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-remove-link/rebuild.py"))
A, B, U, O, C, T, S, digest, require = [E[n] for n in ("A", "B", "U", "O", "C", "T", "S", "digest", "require")]
INSERT = "16insert_recursing17h"
ANCHOR = "/node.rs:694:9"
PAYLOAD = "/node.rs:670:9"


def prepare(root, deps, overlay, resolver, fixed):
    # Exclude both previous categories. Do not use old trial values or conclusions about a callee.
    previous = {r["id"] for kind in ("linked", "finite") for r in
                json.loads((EARLIER / (kind + "-comparison.json")).read_bytes())["records"]}
    rows, wanted = E["sources"](root, deps, overlay)
    definitions = E["definitions"](wanted)
    callers, excluded, payloads, signature = {}, [], {}, None
    for va, identifier, symbol, row, obj, i, group in rows:
        if identifier in previous:
            continue
        refs = sorted(obj.fields[i])
        if any(k == 4 and INSERT not in ref[0] and ref[0] != "_Unwind_Resume" for _, k, _, ref in refs):
            excluded.append(identifier)
            continue
        name, = [ref[0] for _, _, _, ref in refs if INSERT in ref[0]]
        other, (_, index, val, size) = definitions[group, name]
        source = other.section(index)
        require(other.functions[name] == index and val == 0 and len(source) == size, "external section")
        locations = {}
        for p, kind, add, ref in sorted(other.fields[index]):
            if kind != 2 or not other.sections[ref[1]].startswith(".data.rel.ro"):
                continue
            key = B["data_key"](other, ref, resolver, payloads)
            require(add == -4 and source[p:p + 4] == bytes(4), "compiler Location field")
            locations.setdefault(key, []).append(p)
        if signature is None:
            signature = sorted(locations)
        require(len(signature) == 8 and sorted(locations) == signature, "helper Locations")
        fields, bindings = [], {}
        raw = obj.section(i)
        for pos, kind, add, ref in refs:
            key = ref[0]
            require(add == -4 and raw[pos:pos + 4] == bytes(4), "caller operand")
            if key == name:
                require(kind == 4, "insert_recursing direct call")
            elif kind == 2:
                data, reference = definitions[group, key]
                key = B["data_key"](data, reference, resolver, payloads)
                if not key.endswith(PAYLOAD):
                    require(payloads[key]["kind"] == "literal", "caller constant")
                    bindings[key], = payloads[key]["candidates"]
            else:
                value, = T["options"](resolver, obj, kind, ref)
                require(fixed.setdefault(key, value) == value, "fixed slot")
                bindings[key] = value
            fields.append((pos, kind, add, key))
        require(va not in callers and row["dependency"] == "rust-alloc" and
                digest(raw) == row["source_body_sha256"], "caller metadata")
        callers[va] = identifier, symbol, row, raw, fields, bindings, name, source, locations
    require((len(rows), len(previous), len(excluded), len(callers)) == (223, 131, 13, 79), "cohort")
    return callers, excluded, signature, payloads


def edge(raw, pos, va):
    return va + pos + 4 + struct.unpack_from("<i", raw, pos)[0]


def witnesses(tmp, node, callers, signature, payloads):
    text, = [s for s in C["sections"](node) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    frames = [(f["start"], f["end"]) for f in C["fde_extents"](node)[1] if f["section"] == ".text"]
    frames.sort()
    require(all(a[1] <= b[0] for a, b in zip(frames, frames[1:])), "overlapping FDEs")
    anchors = {s: key for key in signature for s in payloads[key]["candidates"]}
    key, = [k for k in signature if k.endswith(ANCHOR)]
    location, = [k for k in payloads if k.endswith(PAYLOAD)]
    entry, = [k for k in signature if k.endswith("/map/entry.rs:416:46")]
    end = max(callers)
    candidates = []
    for va, stop in frames:
        if va in callers or va >= end or not 500 <= stop - va <= 15000:
            continue
        raw = node[va + shift:stop + shift]
        found = set()
        off = -1
        while True:
            off = raw.find(b"\x48\x8d", off + 1)
            if off < 0 or off + 7 > len(raw):
                break
            if raw[off + 2] & 0xc7 == 5:
                found.add(anchors.get(edge(raw, off + 3, va)))
        if found.issuperset(signature):
            candidates.append((va, raw))
    placements = defaultdict(list)
    regions = {}
    for (va, raw), (start, instructions) in zip(candidates, L["decode"](tmp, candidates), strict=True):
        require(va == start, "witness address")
        sites, addresses = defaultdict(list), {}
        for off, ins, op in instructions:
            if len(ins) != 7 or not op.startswith("lea") or ins[1] != 0x8d or ins[2] & 0xc7 != 5:
                continue
            target = edge(ins, 3, va + off)
            if target in anchors:
                name = anchors[target]
                sites[name].append(off)
                require(addresses.setdefault(name, target) == target, "mixed Location copies")
        require(sorted(addresses) == signature, "decoded Location set")
        anchor = addresses[key]
        require(addresses[entry] + 48 == anchor and anchor - 24 in payloads[location]["candidates"],
                "intervening Location")
        placements[anchor].append(va)
        regions[va] = dict(start=va, length=len(raw), sha256=digest(raw), layout=L["layout"](instructions),
                           sites=[sites[k] for k in signature], addresses=[addresses[k] for k in signature])
    require(not callers.keys() & regions.keys(), "measured reference")
    return regions, placements, location


def generate(root, deps, overlay, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "wrong node #115")
    wrapper = A["rallocx_wrapper"](deps, cc)
    read, fixed, allocators = A["index_node"](node, wrapper)
    std, thin = [json.loads((U[n] / "census.json").read_bytes()) for n in ("STD", "THIN")]
    resolver = U["Resolver"](node, U["anchor_table"](std, thin), read, fixed["_Unwind_Resume"])
    for name, value in fixed.items():
        if name.startswith("_rjem_"):
            resolver.slots[name].append(value)
    chain = O["error_chain"](std, node, resolver)
    callers, excluded, signature, payloads = prepare(root, deps, overlay, resolver, fixed)
    with tempfile.TemporaryDirectory() as tmp:
        witnesses_by_va, groups, location = witnesses(Path(tmp), node, callers, signature, payloads)
        profiles = {v: L["layout"](ins) for v, ins in
                    L["decode"](Path(tmp), [(v, row[7]) for v, row in callers.items()])}
        direct = {v: L["layout"](ins) for v, ins in
                  L["decode"](Path(tmp), [(v, row[3]) for v, row in callers.items()])}
    predictions = {}
    for va, profile in profiles.items():
        require(direct[va]["length_field"] == profile["length_field"], "caller and helper layout")
        anchor = max((k for k in groups if max(groups[k]) < va), key=lambda k: max(groups[k]))
        candidates = [w for w in groups[anchor] if L["compatible"](profile, witnesses_by_va[w]["layout"])]
        require(candidates, "no independent witness")
        predictions[va] = anchor, candidates
    files = {}
    for mode in ("linked", "finite"):
        archive, records, misses = bytearray(), [], []
        for va, (anchor, candidates) in predictions.items():
            if (mode == "linked") != (len(candidates) == 1):
                continue
            identifier, symbol, row, raw, fields, fixed_fields, name, source, locations = callers[va]
            bindings = {**fixed_fields, location: anchor - 24}

            def link(addr):
                return U["place"](raw, fields, va, {**bindings, name: addr})

            trials = {addr: link(addr) for addr in candidates}
            target = read(row)
            chosen, = [addr for addr, code in trials.items() if code == target]
            linked = trials[chosen]
            baseline = min(candidates, key=lambda w: (abs(witnesses_by_va[w]["length"] - len(source)), w))
            if baseline != chosen:
                old = trials[baseline]
                misses.append(dict(id=identifier, binding=baseline, sha256=digest(old),
                                   mismatches=[i for i, (a, b) in enumerate(zip(old, target)) if a != b]))
            other = next(w for w in candidates + list(witnesses_by_va) if w != chosen)
            wrong = link(other)
            alternate = next(w for w in payloads[location]["candidates"] if w != anchor - 24)
            shifted = U["place"](raw, fields, va, {**bindings, name: chosen, location: alternate})
            require(shifted != target, "wrong Location control")
            before = sum(a == b for a, b in zip(raw, target))
            require(wrong != target and len(raw) == len(target) > before, "negative control")
            records.append(dict(id=identifier, dependency=row["dependency"], source_symbol=symbol,
                                source_sha256=digest(raw), fields=fields, layout=direct[va],
                                helper=name, helper_source_sha256=digest(source), helper_size=len(source),
                                helper_layout=profiles[va], helper_location_fields=locations,
                                anchor=anchor, bindings={**bindings, name: chosen},
                                trials={v: digest(b) for v, b in trials.items()}, offset=len(archive),
                                sha256=digest(linked), length=len(raw), before_raw_equal_bytes=before,
                                wrong_location=alternate,
                                wrong_location_mismatches=sum(a != b for a, b in zip(shifted, target)),
                                wrong_binding=other, wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target))))
            archive.extend(linked)
        report = dict(target_sha256=S["TARGET"], mode=mode, wrapper_sha256=digest(wrapper),
                      allocator_helpers=allocators, error_chain=chain, anchors=resolver.used, fixed_bindings=fixed,
                      payloads=payloads, excluded_additional_calls=excluded, witnesses=witnesses_by_va,
                      witness_field_order=signature, groups=groups, linked_sha256=digest(archive), bytes=len(archive),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                      baseline_misses=misses, records=records)
        if mode == "finite":
            for key in ("witnesses", "groups", "payloads", "witness_field_order"):
                del report[key]
            report["witness_report_sha256"] = digest(files["linked-comparison.json"])
        files[mode + "-code.bin"] = bytes(archive)
        files[mode + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, default=C["ROOT"] / "work/target")
    parser.add_argument("--collection-deps", type=Path)
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.collection_deps or C["rebuild_harness"](Path(tmp))
        outputs = generate(args.objects.resolve(), deps.resolve(), args.overlay, args.cc)
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
