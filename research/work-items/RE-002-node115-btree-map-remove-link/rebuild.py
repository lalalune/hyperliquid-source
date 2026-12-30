"""Direct removal calls from BTree node helpers and disjoint Rust panic witnesses."""
import argparse
from bisect import bisect_left
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
TREE = HERE.parent / "RE-002-node115-btree-remove-link"
P = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-bulk-link/rebuild.py"))
E = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-entry-link/rebuild.py"))
L, A, O, U, S, C, T, require, digest = [P[k] for k in ("L", "A", "O", "U", "S", "C", "T", "require", "digest")]
TRACK = "18remove_kv_tracking17h"


def inputs(root, deps, overlay, resolver, fixed):
    selected = set((HERE / "input-ids.txt").read_text(encoding="utf-8").splitlines())
    earlier = {i for i in selected if not i.startswith("node115-coll-w12-")}
    files, archived, sources = P["inputs"](root, deps, overlay, earlier)
    wanted = defaultdict(list)
    for identifier in sorted(selected - earlier):
        row, raw = archived[identifier]
        wanted[row["source_symbol"]].append((identifier, row["source_symbol"], row, raw))
    for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o")):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF") or b"6remove17h" not in data:
            continue
        for name in U["Object"](data).functions:
            files[path].extend(wanted.pop(T["canonical"](name), []))
    require(not wanted, "collection definitions")
    pending, external = [], defaultdict(set)
    for path, rows in sorted(files.items(), key=lambda v: v[0].name):
        if not rows:
            continue
        group = path.parent, path.name.split(".")[0]
        obj = U["Object"](path.read_bytes())
        indices = {T["canonical"](n): i for n, i in obj.functions.items()}
        for identifier, symbol, row, raw in rows:
            index = indices[T["canonical"](symbol)]
            refs = sorted(obj.fields[index])
            require(obj.section(index) == raw and digest(raw) == row["source_body_sha256"] and
                    [t[:3] for t in refs] == [(f["offset"], f.get("type", f.get("kind")), f["addend"])
                                              for f in row["relocations"]], "source and relocation geometry")
            for _, k, _, ref in refs:
                if (k == 2 or TRACK in ref[0]) and not ref[1]:
                    external[group].add(ref[0])
            pending.append((identifier, symbol, row, raw, refs, group, obj))
    definitions = E["definitions"](external)
    callers, payloads, helpers = {}, {}, {}
    for identifier, symbol, row, raw, refs, group, obj in pending:
        fields = []
        for pos, kind, add, ref in refs:
            require(raw[pos:pos + 4] == bytes(4) and add == -4, "caller operand")
            key = ref[0]
            if kind == 2 or TRACK in key:
                other, target = (obj, ref) if ref[1] else definitions[group, key]
                if kind == 2:
                    key = P["payload_key"](other, target, resolver, payloads)
                else:
                    _, index, offset, size = target
                    section = other.section(index)
                    require(kind == 4 and not offset and size == len(section), "helper extent")
                    calls = []
                    for p, k, a, r in sorted(other.fields[index]):
                        n = T["canonical"](r[0] or other.sections[r[1]].removeprefix(".text."))
                        require(k == 4 and a == -4 and section[p:p + 4] == bytes(4)
                                and L["LEAF"] in n, "tracking helper's child")
                        calls.append((p, k, a, n))
                    require(len(calls) == 2 and calls[0][3] == calls[1][3], "two matching leaf calls")
                    key = digest(section)
                    previous = helpers.setdefault(key, (section, calls))
                    require(previous[0] == section and [c[:3] for c in previous[1]] == [c[:3] for c in calls],
                            "helper alias mismatch")
            else:
                value, = T["options"](resolver, obj, kind, ref)
                require(fixed.setdefault(key, value) == value, "fixed binding")
            fields.append((pos, kind, add, key))
        va = row["start"]
        callee, = [f[3] for f in fields if f[3] in helpers]
        name, = [ref[0] for _, _, _, ref in refs if TRACK in ref[0]]
        require(row["dependency"] == "rust-alloc" and va not in callers, "caller metadata")
        callers[va] = identifier, symbol, row, raw, fields, callee, name
    require(len(callers) == len(selected) == 50 and len(payloads) == 3, "removal cohort")
    return callers, helpers, payloads, sources


def tracking(helpers, callers, frames, body):
    previous = (TREE / "linked-comparison.json").read_bytes()
    packet = json.loads(previous)
    require(packet["target_sha256"] == S["TARGET"], "leaf witnesses")
    sites = {}
    for key, witness in packet["witnesses"].items():
        va = int(key)
        require(va == witness["start"] and va not in callers and frames[va] == witness["end"] and
                digest(body(va)) == witness["sha256"], "leaf witness")
        sites[va] = witness["sha256"]
    sizes = defaultdict(list)
    for va, end in frames.items():
        if va not in callers and va not in sites:
            sizes[end - va].append(va)
    evidence = {}
    for key, (section, calls) in helpers.items():
        hits = {}
        for va in sizes[len(section)]:
            native = body(va)
            first = calls[0][0]
            if native[:first] != section[:first]:
                continue
            for leaf in sites:
                linked = U["place"](section, calls, va, {calls[0][3]: leaf})
                if linked == native:
                    require(va not in hits, "ambiguous leaf")
                    hits[va] = dict(leaf=leaf, sha256=digest(linked))
        require(hits, "no complete helper")
        evidence[key] = dict(length=len(section), fields=calls, matches=hits)
    return evidence, sites, digest(previous)


def witnesses(tmp, callers, payloads, fixed, frames, body):
    names = {s: name for name, payload in payloads.items() for s in payload["candidates"]}
    measured = sorted(callers)
    required = [fixed[n] for n in fixed if n.endswith(("13unwrap_failed", "9panicking5panic"))]
    require(len(required) == 2, "panic slots")
    candidates = []
    for va, end in frames.items():
        if va in callers:
            continue
        i = bisect_left(measured, va - 65535)
        if i == len(measured) or measured[i] >= va + 65536:
            continue
        raw = body(va)
        found, pos = set(), -1
        while True:
            pos = raw.find(b"\x48\x8d", pos + 1)
            if pos < 0 or pos + 7 > len(raw):
                break
            if raw[pos + 2] & 0xc7 == 5:
                found.add(names.get(va + pos + 7 + struct.unpack_from("<i", raw, pos + 3)[0]))
        if found.issuperset(payloads):
            candidates.append((va, raw))
    traces = {}
    for va, instructions in L["decode"](tmp, candidates):
        addresses, loads, calls = {}, defaultdict(list), defaultdict(list)
        for pos, ins, op in instructions:
            if len(ins) == 7 and op.startswith("lea") and ins[1] == 0x8d and ins[2] & 0xc7 == 5:
                address = va + pos + 7 + struct.unpack_from("<i", ins, 3)[0]
                if address in names:
                    key = names[address]
                    require(addresses.setdefault(key, address) == address, "inconsistent payload")
                    loads[key].append(pos)
            if len(ins) == 6 and op.startswith("call") and ins[:2] == b"\xff\x15":
                address = va + pos + 6 + struct.unpack_from("<i", ins, 2)[0]
                if address in required:
                    calls[address].append(pos)
        if addresses.keys() == payloads.keys() and set(required) == calls.keys():
            traces[va] = dict(start=va, length=len(body(va)), sha256=digest(body(va)),
                              addresses=addresses, loads=loads, calls=calls)
    return traces


def generate(root, deps, overlay, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "wrong node #115")
    wrapper = A["rallocx_wrapper"](deps, cc)
    read, fixed, allocators = A["index_node"](node, wrapper)
    std, thin = [json.loads((U[k] / "census.json").read_bytes()) for k in ("STD", "THIN")]
    resolver = U["Resolver"](node, U["anchor_table"](std, thin), read, fixed["_Unwind_Resume"])
    for name, value in fixed.items():
        if name.startswith("_rjem_"):
            resolver.slots[name].append(value)
    callers, helpers, payloads, sources = inputs(root, deps, overlay, resolver, fixed)
    text, = [x for x in C["sections"](node) if x["name"] == ".text"]
    delta = text["offset"] - text["address"]
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}
    ordered = sorted(frames)
    require(all(frames[a] <= b for a, b in zip(ordered, ordered[1:])), "overlapping FDEs")

    def body(va):
        return node[va + delta:frames[va] + delta]

    evidence, leaves, prior = tracking(helpers, callers, frames, body)
    with tempfile.TemporaryDirectory() as tmp:
        traces = witnesses(Path(tmp), callers, payloads, fixed, frames, body)
    predictions = {}
    for va, row in sorted(callers.items()):
        nearby = sorted(v for v in traces if abs(v - va) < 65536)
        require(nearby and all(traces[v]["addresses"] == traces[nearby[0]]["addresses"] for v in nearby),
                "no agreement for " + row[0])
        candidates = sorted(w for w in evidence[row[5]]["matches"] if 0 < va - w < 2**24)
        require(candidates, "no matching helper in range")
        predictions[va] = candidates, nearby, traces[nearby[0]]["addresses"]
    outputs = {}
    for mode in ("linked", "finite"):
        archive, records, misses = bytearray(), [], []
        for va, (candidates, nearby, data) in predictions.items():
            if (mode == "linked") != (len(candidates) == 1):
                continue
            identifier, symbol, row, raw, fields, key, name = callers[va]

            def link(addr):
                return U["place"](raw, fields, va, {**fixed, **data, key: addr})

            trials = {addr: link(addr) for addr in candidates}
            target = read(row)
            chosen, = [addr for addr, code in trials.items() if code == target]
            code = trials[chosen]
            before = sum(a == b for a, b in zip(raw, target))
            alternate = next(w for w in candidates + [fixed["_Unwind_Resume"]] if w != chosen)
            wrong = link(alternate)
            loc, = [k for k in data if k.endswith(":614:42")]
            other = next(w for w in payloads[loc]["candidates"] if w != data[loc])
            shifted = U["place"](raw, fields, va, {**fixed, **data, key: chosen, loc: other})
            require(len(raw) == len(target) > before and wrong != target and shifted != target,
                    "negative control")
            if candidates[-1] != chosen:
                old = trials[candidates[-1]]
                misses.append(dict(id=identifier, binding=candidates[-1], sha256=digest(old),
                                   mismatches=[i for i, (a, b) in enumerate(zip(old, target)) if a != b]))
            records.append(dict(id=identifier, source_symbol=symbol, dependency=row["dependency"],
                                source_sha256=digest(raw), fields=fields, callee=name, callee_sha256=key,
                                witnesses=nearby, data=data, trials={w: digest(b) for w, b in trials.items()},
                                binding=chosen, offset=len(archive), length=len(raw), sha256=digest(code),
                                before_raw_equal_bytes=before, wrong_binding=alternate, wrong_location=other,
                                wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target)),
                                wrong_location_mismatches=sum(a != b for a, b in zip(shifted, target))))
            archive.extend(code)
        report = dict(target_sha256=S["TARGET"], mode=mode, linked_sha256=digest(archive), bytes=len(archive),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                      baseline_misses=misses, records=records)
        if mode == "linked":
            report.update(inputs=sources, prior_sha256=prior, leaf_hashes=leaves, wrapper_sha256=digest(wrapper),
                          allocator_helpers=allocators, anchors=resolver.used, fixed_bindings=fixed,
                          payloads=payloads, helpers=evidence, witnesses=traces)
        else:
            report["witness_report_sha256"] = digest(outputs["linked-comparison.json"])
        outputs[mode + "-code.bin"] = bytes(archive)
        outputs[mode + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return outputs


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
