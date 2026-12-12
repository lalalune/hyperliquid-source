"""Link Rust sysroot callers from compiler data, relative vtables and external helper FDEs."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE.parent / "RE-002-node115-std-table-link/rebuild.py"))
H, T, U, S, C, require, digest, label = [P[k] for k in ("H", "T", "U", "S", "C", "require", "digest", "label")]
MEASURE = {
    0x1687c30, 0x16884d0, 0x16885f0, 0x1688810, 0x16892a0,
    0x5c72e40, 0x5c74110, 0x5c754a1, 0x5c7f7f0, 0x5c80340, 0x5c812d0,
    0x5c817e0, 0x5c903d0, 0x5c93b50, 0x5ca58d0, 0x5ca5df0, 0x5ca9160,
    0x5ca9f00, 0x5cad7b0,
}


class Resolver(U["Resolver"]):
    def verify_anchor(self, name):
        _, r = self.anchors[name]
        if r["start"] in MEASURE:
            self.assigned[name] = r["start"]
            return r["start"]
        return super().verify_anchor(name)



def jump_tables(rows, resolver):
    """Solve base + entry(base) = code + addend - field offset for all source table entries."""
    tables, todo = {}, defaultdict(list)
    for v in sorted(MEASURE):
        _, o, i, _ = rows[v]
        for j in sorted({ref[1] for p, k, a, ref in o.fields[i] if k == 2}):
            if not o.sections[j].startswith(".rodata.") or not o.fields[j]:
                continue
            b, fs = o.section(j), sorted(o.fields[j])
            # LLVM packs multiple tables in one section. Each RIP-relative load identifies a base.
            starts = sorted({a+4 for p, k, a, ref in o.fields[i] if k == 2 and ref[1] == j})
            require(starts[0] == 0 and starts[-1] < len(b) and all(x % 4 == 0 for x in starts), "table bases")
            offsets = [a-p+max(x for x in starts if x <= p) for p, k, a, ref in fs]
            require(b == bytes(len(b)) and o.sh[j][8] == 4 and
                    [p for p, k, a, ref in fs] == list(range(0, len(b), 4)) and
                    all(k == 2 and ref[1:] == (i, 0, 0) for p, k, a, ref in fs) and
                    all(0 <= u < len(o.section(i)) for u in offsets), "switch section")
            targets = [v + a - p for p, k, a, ref in fs]
            todo[targets[0]].append((v, j, targets, starts, offsets))
    require(sum(map(len, todo.values())) == 1, "switch count")
    ro, base = resolver.ro, resolver.ro_va
    for idx, (first,) in enumerate(struct.iter_unpack("<i", ro[:len(ro)//4*4])):
        at = base + 4*idx
        for v, j, targets, starts, offsets in todo.get(first + at, []):
            data = b"".join(struct.pack("<i", t-at) for t in targets)
            if not ro.startswith(data, 4*idx):
                continue
            require(v not in tables, "ambiguous switch table")
            tables[v] = dict(section=j, start=at, entries=len(targets), length=len(data), sha256=digest(data),
                             table_offsets=starts, source_offsets=offsets)
    require(len(tables) == 1, "missing switch table")
    return tables


def bind_helpers(rows, witnesses, resolver, matches, read, node, shift):
    # Each private helper lies between other independently assigned functions in its compiler member.
    out = {}
    for v, size in [(0x16884d0, 9), (0x5c72e40, 75), (0x5c7f7f0, 48), (0x5c903d0, 172)]:
        _, o, i, _ = rows[v]
        j, = {f[1] for p, k, a, f in o.fields[i]
              if o.sections[f[1]].startswith(".text.") and len(o.section(f[1])) == size}
        fs = sorted(o.fields[j])
        fields = [(p, k, a, idx) for idx, (p, k, a, f) in enumerate(fs)]
        choices = [T["options"](resolver, o, k, f) for p, k, a, f in fs]
        possible = matches(o, j)
        full = []
        if all(len(c) == 1 for c in choices):
            for t in possible:
                linked = U["place"](o.section(j), fields, t, [c[0] for c in choices])
                if linked == node[t+shift:t+shift+size]:
                    full.append(t)
            require(full, "helper failed to link")
        anchors = sorted((u, w) for w, (_, obj, u, _) in witnesses.items() if obj is o)
        before = max((u, w) for u, w in anchors if u < j)
        after = min(((u, w) for u, w in anchors if u > j), default=None)
        selected, = [t for t in (full or possible) if before[1] < t and (after is None or t < after[1])]
        out[v] = dict(section=j, before=before, after=after, address=selected, source_sha256=digest(o.section(j)),
                      length=size, fields=fields, choices=choices, same_geometry=possible, linked=full,
                      sha256=digest(node[selected+shift:selected+shift+size]))

    # The ThinLTO panic_with_hook section changes the rlib layout. Only it has a complete FDE shape match.
    versions = {}
    for v in (0x5c80340, 0x5c812d0):
        _, o, i, _ = rows[v]
        name, j = next((label(o, f), f[1]) for p, k, a, f in o.fields[i]
                       if k == 9 and label(o, f).endswith("15panic_with_hook"))
        versions[v] = dict(symbol=name, length=len(o.section(j)), source_sha256=digest(o.section(j)),
                           matches=matches(o, j))
    require(versions[0x5c80340]["symbol"] == name and not versions[0x5c80340]["matches"], "archive negative")
    t, = versions[0x5c812d0]["matches"]
    slot, = resolver.slots[t]
    hook, = {label(obj, f) for obj, idx in [rows[0x5c74110][1:3]] for p, k, a, f in obj.fields[idx]
             if k == 9 and label(obj, f).endswith("9panicking4HOOK")}
    original = node[shift+t:shift+t+len(o.section(j))]
    sites = [(p, a, t+p-a+struct.unpack_from("<i", original, p)[0])
             for p, k, a, f in o.fields[j] if k == 9 and label(o, f) == hook]
    hook_slot, = {q for p, a, q in sites}
    require(len(sites) == 2 and hook_slot in [s for target, ss in resolver.slots.items()
                                             if isinstance(target, int) for s in ss], "disjoint hook sites")
    panic = dict(versions=versions, address=t, sha256=digest(original), references=sites,
                 symbols={name: slot, hook: hook_slot})
    return out, panic


def data_placements(rows, core, resolver, lookup, read):
    std = rows[0x5ca9160][1]
    locations, groups = {}, []

    def packed(o, ordinals):
        parts = []
        for ordinal in ordinals:
            i, = [i for i, n in enumerate(o.sections)
                  if n.startswith(".rodata..Lanon.") and n.endswith("." + str(ordinal))]
            parts.append(i)
        require(parts == sorted(parts) and all(not o.fields[j] for j in parts), "literal order")
        b = b"".join(o.section(j) for j in parts)
        require(resolver.ro.count(b) == 1, "duplicate literals")
        start = address = resolver.ro_va + resolver.ro.index(b)
        names = []
        for j in parts:
            name = label(o, ("", j, 0, 0))
            require(address % o.sh[j][8] == 0, "alignment")
            names.append(name)
            locations[name] = address
            address += len(o.section(j))
        groups.append(dict(names=names, address=start, length=len(b), sha256=digest(b)))

    packed(core, [168, 169, 170, 171, 174])
    packed(core, [376, 377, 378, 379])
    packed(std, [360, 361, 362, 363, 364, 366])
    # The two one-byte compiler strings have separate private names but the same mergeable payload.
    (w, o, i, n) = rows[0x5c99840]
    p, k, a, f = next(field for field in o.fields[i]
                      if o.sections[field[3][1]] == ".rodata.str1.1" and field[3][3] == 1)
    require(k == 2 and o.section(f[1])[f[2]] == 0 and o.sh[f[1]][2] & 48 == 48, "empty string")
    q = w["start"]+p-a+struct.unpack_from("<i", read(w), p)[0]
    require(resolver.ro[q-resolver.ro_va] == 0, "merged empty string")
    empty = dict(start=w["start"], source_symbol=n, sha256=w["target_body_sha256"],
                 source_sha256=w["source_body_sha256"], offset=p, addend=a, address=q)
    # Consecutive 24-byte records in the retained panic-location list.
    family, = {n.rsplit(".", 1)[0] for n in locations if n.endswith(".366")}
    for ordinal, next_ordinal in [(409, 413)]:
        marker = family + "." + str(next_ordinal)
        q = lookup(2, marker)
        require(q is not None, "neighbor " + marker)
        name = family + "." + str(ordinal)
        locations[name] = q - 24
        groups.append(dict(anchor=marker, address=q, preceding=name, length=24))
    return locations, groups, empty


def static_data(node, sections, resolver, matches, rows, locations):
    def section(key):
        r = sections[key]
        return node[r["offset"]:r["offset"] + r["size"]]

    start = sections[".data.rel.ro"]["address"]
    data = section(".data.rel.ro")
    dyn = {q: value for q, info, value in struct.iter_unpack("<QQq", section(".rela.dyn"))
           if info == 8 and start <= q < start+len(data)}
    inverse = defaultdict(list)
    for q, value in dyn.items():
        inverse[value].append(q)

    def candidates(o, j):
        b = o.section(j)
        parts = []
        possible = None
        for p, k, a, f in sorted(o.fields[j]):
            require(k == 1 and b[p:p+8] == bytes(8), "R_X86_64_64")
            name, s = label(o, f), f[1]
            if o.sections[s].startswith(".rodata"):
                length = int.from_bytes(b[8:16], "little")
                raw = o.section(s)[f[2]+a:f[2]+a+length]
                require(1 <= len(raw) == length <= 1024, "pointer payload")
                positions, pos = [], resolver.ro.find(raw)
                while pos >= 0:
                    positions.append(resolver.ro_va + pos)
                    pos = resolver.ro.find(raw, pos+1)
                if name in locations:
                    require(locations[name] in positions, "literal mismatch")
                    positions = [locations[name]]
                method = "literal"
            else:
                require(a == 0, "method offset")
                positions = T["options"](resolver, o, 4, f)
                method = "assigned symbol"
                if not positions:
                    positions = matches(o, s)
                    method = "disjoint FDE geometry"
            require(positions, "method or payload " + name)
            slots = {q-p for t in positions for q in inverse[t]}
            possible = slots if possible is None else possible & slots
            parts.append(dict(offset=p, symbol=name, method=method, addend=a, candidates=len(positions)))
        valid = []
        for q in sorted(possible):
            if q < start or q+len(b) > start+len(data) or q % o.sh[j][8]:
                continue
            actual = bytearray(data[q-start:q-start+len(b)])
            if {p for p in range(0, len(b), 8) if q+p in dyn} != {x["offset"] for x in parts}:
                continue
            for x in parts:
                actual[x["offset"]:x["offset"]+8] = bytes(8)
            if actual == b:
                valid.append(q)
        return dict(length=len(b), source_sha256=digest(b), references=parts, candidates=valid, section=j)

    results = {}
    for v in sorted(MEASURE):
        _, o, i, _ = rows[v]
        for p, k, a, f in sorted(o.fields[i]):
            name, j = label(o, f), f[1]
            if k != 2 or name in results or not o.sections[j].startswith(".data.rel.ro."):
                continue
            if name.endswith(".78") or len(T["options"](resolver, o, k, f)) == 1 and name not in locations:
                continue
            results[name] = candidates(o, j)
    left, right = [next(t for n, t in results.items() if n.endswith(s)) for s in (".441", ".442")]
    require(left["section"] < right["section"] and left["candidates"] == right["candidates"] and
            len(left["candidates"]) == 2, "exception tables")
    left["address"], right["address"] = left["candidates"]
    require(right["address"] == left["address"]+left["length"], "exception table separation")
    for name, t in results.items():
        if "address" not in t:
            candidates_ = t["candidates"]
            if name in locations:
                candidates_ = [q for q in candidates_ if q == locations[name]]
            require(len(candidates_) == 1, "table selection " + name)
            t["address"] = candidates_[0]
        for x in t["references"]:
            x["target"] = dyn[t["address"]+x["offset"]]
    return results


def select(v, o, k, ref, options, resolver, lookup, core, layout, bounds, tables, auxiliary, panic, data, empty):
    n, j, x, size = label(o, ref), *ref[1:]
    if k == 9 and n in panic["symbols"]:
        return panic["symbols"][n], "panic helper and slot"
    if k == 2 and n in data:
        return data[n]["address"], "relative table"
    if k == 2 and o.sections[j] == ".rodata.str1.1" and size:
        needle = o.section(j)[x:x+size]
        if needle == bytes(1):
            require(o.sh[j][2] & 48 == 48, "mergeable string")
            return empty["address"], "merged empty string"
        # Search only independently delimited strings before the merged vector pool.
        if size <= 5:
            marker = bytes(1)+needle
            pool = resolver.ro[:bounds["start"]-resolver.ro_va]
            require(pool.count(marker) == 1, "ambiguous short string")
            return resolver.ro_va+pool.index(marker)+1, "delimited string"
    if k == 2 and o.sections[j] == ".rodata.cst8":
        b = o.section(j)[x:x+8]
        q, = [q for q in options if q % 8 == 0 and resolver.ro.startswith(b, q-resolver.ro_va)]
        return q, "aligned constant"
    return P["select"](v, o, k, ref, options, resolver, lookup, core, layout, bounds, tables, auxiliary)


def generate(deps, node):
    require(digest(node) == S["TARGET"], "wrong node #115")
    earlier = (T["HERE"] / "linked-comparison.json").read_bytes()
    shared_data = (H["SHARED"] / "linked-comparison.json").read_bytes()
    prior, shared = json.loads(earlier), json.loads(shared_data)
    std, thin = [(U[k] / "census.json").read_bytes() for k in ("STD", "THIN")]
    require(prior["target_sha256"] == shared["target_sha256"] == S["TARGET"] and
            prior["census_sha256"] == digest(thin) and prior["sysroot_sha256"] == digest(std), "prior inputs")
    std, thin = json.loads(std), json.loads(thin)
    previous = (H["HERE"] / "linked-comparison.json").read_bytes()
    older = json.loads(previous)
    require(older["target_sha256"] == S["TARGET"] and older["earlier_sha256"] == digest(earlier) and
            older["shared_sha256"] == digest(shared_data), "other placements")
    thinrows, witnesses, inputs, core = H["source"](deps, std, thin, prior, shared)
    rows = {v: (dict(r, id=f"node115-std-{v:x}"), o, i, n)
            for v, (r, o, i, n) in witnesses.items() if v not in thinrows}
    rows.update(thinrows)
    previous_sites = set(map(int, older["witnesses"])) | set(map(int, shared["witnesses"])) | H["MEASURE"]
    remaining = rows.keys() - previous_sites
    require(len(remaining) == 70 and MEASURE <= remaining, "unclaimed non-witness set")
    prior_data = (P["HERE"] / "linked-comparison.json").read_bytes()
    baseline = json.loads(prior_data)
    require(baseline["previous_sha256"] == digest(previous) and baseline["target_sha256"] == S["TARGET"],
            "previous exclusions")
    sites = set(map(int, baseline["witnesses"])) | {t["start"] for t in baseline["constant_pool"]["bounds"]}
    remaining -= P["MEASURE"] | sites
    require(len(remaining) == 32 and MEASURE <= remaining, "disjoint measurements")
    witnesses = {v: row for v, row in rows.items() if v not in MEASURE | H["MEASURE"]}
    sections = {s["name"]: s for s in C["sections"](node)}
    shift = sections[".text"]["offset"] - sections[".text"]["address"]
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}
    require(all(frames[v] == w["end"] for v, (w, o, i, n) in rows.items()), "FDE extents")

    def read(w):
        return node[w["start"]+shift:w["end"]+shift]

    anchors = U["anchor_table"](std, thin)
    for r in std["records"]:
        for alias in r.get("identical_sources", []):
            anchors.setdefault(alias["symbol"], (U["STD"], r))
    fixed = prior["fixed_bindings"]
    resolver = Resolver(node, anchors, read, fixed["_Unwind_Resume"])
    resolver.assigned = {}
    for name, q in fixed.items():
        if name.startswith("_rjem_"):
            require(not resolver.slots[name], "allocator conflict")
            resolver.slots[name].append(q)
    lookup, owners = H["observe"](witnesses, read)
    by_length = defaultdict(list)
    for start, end in frames.items():
        if start not in MEASURE:
            by_length[end-start].append(start)

    def matches(o, i):
        raw, refs = o.section(i), sorted(o.fields[i])
        require(raw and o.sections[i].startswith(".text.") and
                all(k in (2, 4, 9, 20, 21, 23) and raw[p:p+4] == bytes(4) for p, k, a, f in refs),
                "helper geometry " + str(i))
        answers = []
        for t in sorted(by_length[len(raw)]):
            observed = bytearray(node[shift+t:shift+t+len(raw)])
            for p, k, a, f in refs:
                observed[p:p+4] = bytes(4)
            if observed == raw:
                answers.append(t)
        return answers

    layout, groups, empty = data_placements(rows, core, resolver, lookup, read)
    bounds = P["constant_bounds"](witnesses, resolver, read)
    tables = jump_tables(rows, resolver)
    auxiliary, panic = bind_helpers(rows, witnesses, resolver, matches, read, node, shift)
    data = static_data(node, sections, resolver, matches, rows, layout)
    prepared = {}
    for v in sorted(MEASURE):
        w, o, i, name = rows[v]
        selected, fields, bindings, details = {}, [], [], []
        for p, k, a, ref in sorted(o.fields[i]):
            key = k, ref
            if key not in selected:
                n = label(o, ref)
                options = T["options"](resolver, o, k, ref)
                q, method = select(v, o, k, ref, options, resolver, lookup, core, layout, bounds, tables,
                                   auxiliary, panic, data, empty)
                require(q is not None and (not options or q in options),
                        "missing operand " + hex(v) + " " + n)
                if k == 9:
                    got = sections[".got"]
                    require(got["address"] <= q < got["address"] + got["size"] and q % 8 == 0, "bad GOT")
                selected[key] = len(bindings)
                bindings.append(q)
                details.append(dict(symbol=n, method=method, address=q, source_options=options))
            fields.append((p, k, a, selected[key]))
        raw = o.section(i)
        linked = U["place"](raw, fields, v, bindings)
        prepared[v] = raw, fields, details, bindings, linked

    require(owners.keys().isdisjoint(MEASURE), "measured witness")
    code, records = bytearray(), []
    for v, (raw, fields, details, bindings, linked) in prepared.items():
        w, o, i, name = rows[v]
        target = read(w)
        require(digest(target) == w["target_body_sha256"] and linked == target, "raw mismatch " + w["id"])
        wrong = []
        for j in range(len(bindings)):
            alt = list(bindings)
            alt[j] += 8
            control = U["place"](raw, fields, v, alt)
            wrong.append(sum(a != b for a, b in zip(control, target)))
        require(all(wrong), "corruption control")
        records.append(dict(id=w["id"], dependency=w["dependency"], source_symbol=name, fields=fields,
                            source_sha256=digest(raw), offset=len(code), length=len(raw), sha256=digest(linked),
                            references=details, bindings=bindings, candidate_count=1,
                            before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                            wrong_binding_mismatches=wrong[0], wrong_per_reference=wrong))
        code.extend(linked)
    report = dict(mode="linked", target_sha256=S["TARGET"], linked_sha256=digest(code), bytes=len(code),
                  raw_equal_before=sum(x["before_raw_equal_bytes"] for x in records), records=records,
                  earlier_sha256=digest(earlier), shared_sha256=digest(shared_data), inputs=inputs,
                  internal_anchors=resolver.assigned, external_anchors=resolver.used, witnesses=owners,
                  groups=groups, tables=tables, helper_anchors=auxiliary, constant_pool=bounds,
                  previous_sha256=digest(previous), placements_sha256=digest(prior_data),
                  static_data=data, panic=panic, empty_string=empty,
                  deferred=[rows[v][0]["id"] for v in sorted(remaining-MEASURE)])
    return {"linked-code.bin": bytes(code), "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, S["NODE"].open("rb") as fh:
        deps = args.deps or C["rebuild_harness"](Path(tmp))
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as node:
            result = generate(deps.resolve(), node)
    for name, data in result.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()
