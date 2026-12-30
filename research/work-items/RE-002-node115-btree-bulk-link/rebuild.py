"""Resolve Rust BTree balancing calls from independently linked sections and layout witnesses."""
import argparse
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
B = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-data-link/rebuild.py"))
L = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-remove-link/rebuild.py"))
A, U, O, C, T, S, digest, require = [B[k] for k in ("A", "U", "O", "C", "T", "S", "digest", "require")]
LEFT, RIGHT, MERGE = "15bulk_steal_left", "16bulk_steal_right", "25merge_tracking_child_edge"
METHODS = ("9bulk_push", "fix_node_and_affected_ancestors", "14remove_leaf_kv")


def inputs(root, deps, overlay, selected):
    groups, sources, _ = O["select"]()
    directories = [root / "thinlto-surge/x86_64-unknown-linux-gnu/release/deps",
                   *sorted(root.glob("pr-merger-1-*/release/deps"))]
    if overlay:
        directories = sorted(overlay.glob("**/release/deps")) + directories
    by_file = defaultdict(list)
    archived = {}
    for cgu, rows in groups.items():
        for identifier, row, raw in rows:
            archived[identifier] = row, raw
            if identifier in selected:
                path = next(d / cgu for d in directories if (d / cgu).is_file())
                by_file[path].append((identifier, row["symbol"], row, raw))
    packet = A["COLL"]
    listing = (packet / "census.json").read_bytes()
    blob = (packet / "bodies.bin").read_bytes()
    sources[packet.name] = dict(census_sha256=digest(listing), bodies_sha256=digest(blob))
    pending = defaultdict(list)
    for row in json.loads(listing)["windows"]:
        offset = row["source_body_offset"]
        raw = blob[offset:offset + row["end"] - row["start"]]
        archived[row["id"]] = row, raw
        if row["id"] in selected:
            pending[row["source_symbol"]].append((row["id"], row["source_symbol"], row, raw))
    if pending:
        for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o")):
            image = path.read_bytes()
            if not image.startswith(b"\x7fELF") or b"14remove_leaf_kv" not in image:
                continue
            for n in U["Object"](image).functions:
                by_file[path].extend(pending.pop(T["canonical"](n), []))
        require(not pending, "collection object missing")
    return by_file, archived, sources


def clusters(archived, sources, read, selected):
    """Replay both held-out endpoints without rereading measured callers as references."""
    raw = (B["HERE"] / "linked-comparison.json").read_bytes()
    data = json.loads(raw)
    require(data["target_sha256"] == S["TARGET"] and sources == data["inputs"], "prior input hashes")
    verified, result = {}, {}
    for run in data["runs"]:
        if run["method"] not in (LEFT, RIGHT, MERGE, "16insert_recursing"):
            continue
        for key in ("low", "high"):
            endpoint = run[key]
            identifier = endpoint["id"]
            row, source = archived[identifier]
            target = read(row)
            require(identifier not in selected and row["start"] == endpoint["va"] and
                    digest(source) == endpoint["source_sha256"], "disjoint source witness")
            rels = [dict(offset=f["offset"], width=4, kind=f.get("kind", f.get("type")), addend=f["addend"])
                    for f in row["relocations"]]
            require(C["compare"](source, target, rels)["relocation_qualified"], "endpoint attribution")
            require([f["offset"] for f in rels if f["kind"] == 2 and f["addend"] == -4] ==
                    [pos for pos, _ in endpoint["references"]], "endpoint references")
            actual = {}
            for pos, name in endpoint["references"]:
                value = row["start"] + pos + 4 + struct.unpack_from("<i", target, pos)[0]
                require(value in data["payloads"][name]["candidates"] and
                        actual.setdefault(name, value) == value, "payload disagreement")
            require(actual == run["addresses"], "endpoint consistency")
            verified[identifier] = dict(va=row["start"], sha256=digest(target))
    for run in data["runs"]:
        if run["method"] != "16insert_recursing":
            continue
        start = run["low"]["va"]
        nearby = [g for g in data["runs"] if g["method"] in (LEFT, RIGHT, MERGE, "16insert_recursing")
                  and abs(g["low"]["va"] - start) < 2**20]
        if len(nearby) != 4:
            continue
        addresses = {}
        for g in nearby:
            for name, value in g["addresses"].items():
                require(addresses.setdefault(name, value) == value, "neighboring address conflict")
        result[start] = addresses
    require(len(result) == 3, "BTree address families")
    return result, verified, digest(raw)


def payload_key(obj, ref, resolver, payloads):
    _, index, start, size = ref
    if not obj.sections[index].startswith(".rodata") or len(obj.section(index)) != 25:
        return B["data_key"](obj, ref, resolver, payloads)
    raw = obj.section(index)
    require(not start and size in (0, len(raw)) and not obj.fields[index], "short literal section")
    name = digest(raw)
    if name not in payloads:
        at = resolver.ro.find(raw)
        hits = []
        while at >= 0:
            hits.append(resolver.ro_va + at)
            at = resolver.ro.find(raw, at + 1)
        require(hits, "no exact copy of 25-byte literal")
        payloads[name] = dict(kind="literal", sha256=name, size=len(raw), candidates=hits)
    return name


def definitions(by_file, resolver, fixed, selected):
    callers, helpers, payloads = {}, {}, {}
    for path, rows in by_file.items():
        if not rows:
            continue
        obj = U["Object"](path.read_bytes())
        indices = {T["canonical"](name): i for name, i in obj.functions.items()}

        def section(name):
            i = indices[name]
            code, fields = obj.section(i), []
            for pos, kind, add, ref in sorted(obj.fields[i]):
                require(code[pos:pos + 4] == bytes(4) and add == -4, "compiler operand")
                if kind == 2:
                    key = payload_key(obj, ref, resolver, payloads)
                else:
                    key = T["canonical"](ref[0] or obj.sections[ref[1]].removeprefix(".text."))
                    if kind == 4 and key != "_Unwind_Resume":
                        require(key in indices and any(m + "17h" in key for m in (LEFT, RIGHT, MERGE)),
                                "unavailable local helper")
                    else:
                        value, = T["options"](resolver, obj, kind, ref)
                        require(fixed.setdefault(key, value) == value, "conflicting binding")
                fields.append((pos, kind, add, key))
            return code, fields

        for identifier, symbol, row, original in rows:
            raw, fields = section(T["canonical"](symbol))
            require(raw == original and digest(raw) == row["source_body_sha256"] and
                    [f[:3] for f in fields] == [(f["offset"], f.get("type", f.get("kind")), f["addend"])
                                               for f in row["relocations"]], "original source")
            callees = sorted({f[3] for f in fields if f[1] == 4 and f[3] != "_Unwind_Resume"})
            for name in callees:
                pair = section(name)
                require(helpers.setdefault(name, pair) == pair, "inconsistent helper")
            method, = [m for m in METHODS if symbol.split("17h")[0].endswith(m)]
            require(row["start"] not in callers and row["dependency"] == "rust-alloc", "caller metadata")
            callers[row["start"]] = identifier, symbol, row, raw, fields, callees, method
    require({a[0] for a in callers.values()} == selected, "cohort changed")
    return callers, helpers, payloads


def complete_data(cluster, payloads):
    def find(suffix):
        value, = [x for name, x in cluster.items() if name.endswith(suffix)]
        return value

    ref = find("/node.rs:240:77")
    require(find("/node.rs:1876:5") == ref + 72 and find("/map/entry.rs:416:46") == ref - 96,
            "Location ordering")
    # Last matching literal before the known src-len assertion.
    boundary, = [x for name, x in cluster.items() if name.endswith("6e276462f795d3f")]
    addresses = {}
    for name, payload in payloads.items():
        if name in cluster:
            value = cluster[name]
        elif name.endswith(":367:9"):
            value = ref - 144
        elif name.endswith("/node.rs:1360:31"):
            value = ref + 24
        else:
            require(payload["kind"] == "literal", "unplaced Location")
            value = max(x for x in payload["candidates"] if x < boundary)
        require(value in payload["candidates"], "incompatible data address " + name)
        addresses[name] = value
    return addresses


def layout_witnesses(tmp, frames, body, measured, signatures):
    candidates, expected = [], {}
    for va, end in frames.items():
        if va in measured or not 350 < end - va < 2800:
            continue
        nearby = [key for key in signatures if abs(key[0] - va) < 2**20]
        if not nearby:
            continue
        raw = body(va)
        loads, i = set(), -1
        while True:
            i = raw.find(b"\x48\x8d", i + 1)
            if i < 0 or i + 7 > len(raw):
                break
            if raw[i + 2] & 0xc7 == 5:
                loads.add(va + i + 7 + struct.unpack_from("<i", raw, i + 3)[0])
        hits = [key for key in nearby if signatures[key] <= loads]
        if hits:
            expected[va], = hits
            candidates.append((va, raw))
    regions = {}
    for va, instructions in L["decode"](tmp, candidates):
        key = expected[va]
        loads = defaultdict(list)
        for pos, ins, op in instructions:
            if len(ins) == 7 and op.startswith("lea") and ins[1] == 0x8d and ins[2] & 0xc7 == 5:
                value = va + pos + 7 + struct.unpack_from("<i", ins, 3)[0]
                if value in signatures[key]:
                    loads[value].append(pos)
        require(set(loads) == signatures[key], "actual literal and Location references")
        regions[va] = dict(cluster=key[0], method=key[1], length=len(body(va)), sha256=digest(body(va)),
                           loads=loads, layout=L["layout"](instructions))
    return regions


def proposals(tmp, node, callers, helpers, addresses, fixed):
    text, = [x for x in C["sections"](node) if x["name"] == ".text"]
    delta = text["offset"] - text["address"]
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}
    ordered = sorted(frames)
    require(all(frames[a] <= b for a, b in zip(ordered, ordered[1:])), "overlapping FDEs")
    buckets = defaultdict(list)
    for va, end in frames.items():
        if va not in callers:
            buckets[end - va].append(va)

    def body(va):
        return node[va + delta:frames[va] + delta]

    options, evidence, signatures = {}, {}, {}
    for va, row in sorted(callers.items()):
        cluster = min(addresses, key=lambda v: abs(v - va))
        require(abs(cluster - va) < 2**21, "no nearby cluster")
        keys = {}
        options[va] = cluster, keys
        for name in row[5]:
            raw, fields = helpers[name]
            method, = [m for m in (LEFT, RIGHT, MERGE) if m + "17h" in name]
            key = f"{cluster}/{name}"
            keys[name] = key
            if key in evidence:
                continue
            bindings = {**fixed, **addresses[cluster]}
            matches = {w: digest(body(w)) for w in buckets[len(raw)] if abs(va - w) < 2**21 and
                       U["place"](raw, fields, w, bindings) == body(w)}
            evidence[key] = dict(source_sha256=digest(raw), length=len(raw), fields=fields,
                                 whole_matches=matches, candidates=sorted(matches))
            if not matches:
                require(method in (LEFT, RIGHT), "incomplete merge helper")
                refs = {addresses[cluster][n] for _, k, _, n in fields if k == 2}
                require(len(refs) == (8 if method == LEFT else 6), "panic field count")
                require(signatures.setdefault((cluster, method), refs) == refs, "mixed panic signatures")
    regions = layout_witnesses(tmp, frames, body, callers, signatures) if signatures else {}
    absent = [(key, helpers[key.split("/", 1)[1]][0]) for key, e in evidence.items() if not e["candidates"]]
    for key, instructions in L["decode"](tmp, absent):
        cluster, name = key.split("/", 1)
        method, = [m for m in (LEFT, RIGHT) if m + "17h" in name]
        profile = L["layout"](instructions)
        hits = sorted(w for w, h in regions.items() if h["cluster"] == int(cluster)
                      and h["method"] == method and L["compatible"](profile, h["layout"]))
        require(hits, "no compatible disjoint witness")
        evidence[key].update(layout=profile, candidates=hits)
    return options, evidence, regions


def generate(directory, root, deps, overlay, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "wrong node #115")
    selected = set((directory / "input-ids.txt").read_text(encoding="utf-8").splitlines())
    by_file, archived, sources = inputs(root, deps, overlay, selected)
    wrapper = A["rallocx_wrapper"](deps, cc)
    read, fixed, allocators = A["index_node"](node, wrapper)
    groups, endpoints, previous = clusters(archived, sources, read, selected)
    std, thin = [json.loads((U[k] / "census.json").read_bytes()) for k in ("STD", "THIN")]
    resolver = U["Resolver"](node, U["anchor_table"](std, thin), read, fixed["_Unwind_Resume"])
    for name, value in fixed.items():
        if name.startswith("_rjem_"):
            resolver.slots[name].append(value)
    chain = O["error_chain"](std, node, resolver)
    callers, helpers, payloads = definitions(by_file, resolver, fixed, selected)
    addresses = {key: complete_data(group, payloads) for key, group in groups.items()}
    with tempfile.TemporaryDirectory() as tmp:
        options, evidence, regions = proposals(Path(tmp), node, callers, helpers, addresses, fixed)
    outputs = {}
    for mode in ("linked", "finite"):
        archive, records, misses = bytearray(), [], []
        for va, (cluster, keys) in options.items():
            candidates = [evidence[key]["candidates"] for key in keys.values()]
            if (mode == "linked") != all(len(c) == 1 for c in candidates):
                continue
            identifier, symbol, row, raw, fields, names, method = callers[va]
            bindings = {**fixed, **addresses[cluster]}

            def link(values):
                return U["place"](raw, fields, va, {**bindings, **dict(zip(names, values))})

            trials = {values: link(values) for values in product(*candidates)}
            target = read(row)
            chosen, = [values for values, code in trials.items() if code == target]
            linked = trials[chosen]
            before = sum(a == b for a, b in zip(raw, target))
            require(before < len(target) == len(raw) and len(set(trials.values())) == len(trials),
                    "distinct caller trials")
            alternate = next(w for w in candidates[0] + [fixed["_Unwind_Resume"]] if w != chosen[0])
            wrong = link((alternate, *chosen[1:]))
            payload = next(n for _, k, _, n in fields if k == 2 and len(payloads[n]["candidates"]) > 1)
            other = next(w for w in payloads[payload]["candidates"] if w != bindings[payload])
            moved = U["place"](raw, fields, va, {**bindings, **dict(zip(names, chosen)), payload: other})
            require(wrong != target and moved != target, "control")
            near = tuple(min(c, key=lambda x: abs(x - va)) for c in candidates)
            if near != chosen:
                misses.append(dict(id=identifier, bindings=near, sha256=digest(trials[near]),
                                   mismatches=[i for i, (a, b) in enumerate(zip(trials[near], target)) if a != b]))
            records.append(dict(id=identifier, source_symbol=symbol, dependency=row["dependency"], method=method,
                                source_sha256=digest(raw), fields=fields, cluster=cluster, helpers=keys,
                                bindings=dict(zip(names, chosen)), trials=[(vs, digest(code)) for vs, code in trials.items()],
                                offset=len(archive), length=len(raw), sha256=digest(linked), before_raw_equal_bytes=before,
                                wrong_binding=alternate, wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target)),
                                wrong_data=(payload, other), wrong_data_mismatches=sum(a != b for a, b in zip(moved, target))))
            archive.extend(linked)
        report = dict(target_sha256=S["TARGET"], mode=mode, linked_sha256=digest(archive), bytes=len(archive),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                      baseline_misses=misses, records=records)
        if mode == "linked":
            report.update(inputs=sources, previous_sha256=previous, endpoints=endpoints,
                          wrapper_sha256=digest(wrapper), allocator_helpers=allocators, anchors=resolver.used,
                          error_chain=chain, fixed_bindings=fixed, payloads=payloads, addresses=addresses,
                          helpers=evidence, witnesses=regions)
        else:
            report["witness_report_sha256"] = digest(outputs["linked-comparison.json"])
        outputs[mode + "-code.bin"] = bytes(archive)
        outputs[mode + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return outputs


def main(directory):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, default=C["ROOT"] / "work/target")
    parser.add_argument("--collection-deps", type=Path)
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.collection_deps or C["rebuild_harness"](Path(tmp))
        outputs = generate(directory, args.objects.resolve(), deps.resolve(), args.overlay, args.cc)
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((directory / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main(HERE)
