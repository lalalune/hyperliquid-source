"""Resolve unplaced Rust 1.95 sysroot switches, constants and private helper calls."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
H = runpy.run_path(str(HERE.parent / "RE-002-node115-thin-sysroot-neighbor-link/rebuild.py"))
T, U, S, C, require, digest, label = [H[k] for k in ("T", "U", "S", "C", "require", "digest", "label")]
MEASURE = {
    0x167c730, 0x167e9d0, 0x167eed0, 0x167fa70, 0x1681020, 0x16828c0, 0x16829d0, 0x1689b00,
    0x47588de, 0x5c68700, 0x5c75b60, 0x5c75b80, 0x5c75e70, 0x5c76900, 0x5c7d490, 0x5c7f3c0,
    0x5c826c0, 0x5c84210, 0x5c877b0, 0x5c87d50, 0x5c87f70, 0x5c8e150, 0x5c8e190, 0x5c95890,
    0x5c95900, 0x5c98d30, 0x5c9af00, 0x5ca1930, 0x5ca53b0, 0x5ca55c0, 0x5ca5f90, 0x5ca6120,
    0x5ca74e0, 0x5ca75e0, 0x5ca9950, 0x5caaaa0, 0x5cacbf0,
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
    require(sum(map(len, todo.values())) == 18, "switch count")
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
    require(len(tables) == 18, "missing switch table")
    return tables


def literal_groups(rows, core, resolver, lookup):
    locations, groups = {}, []
    std = rows[0x5c84210][1]
    miniz = rows[0x47588de][1]

    def packed(o, ordinals):
        indices = []
        for ord_ in ordinals:
            i, = [j for j, n in enumerate(o.sections)
                  if n.startswith(".rodata..Lanon.") and n.endswith("." + str(ord_))]
            indices.append(i)
        require(indices == sorted(indices) and not any(o.fields[i] for i in indices), "packed literals")
        b = b"".join(o.section(i) for i in indices)
        require(resolver.ro.count(b) == 1, "ambiguous literal group")
        base = q = resolver.ro_va + resolver.ro.index(b)
        names = []
        for i in indices:
            require(q % o.sh[i][8] == 0, "literal alignment")
            n = label(o, ("", i, 0, 0))
            locations[n] = q
            names.append(n)
            q += len(o.section(i))
        groups.append(dict(method="packed", names=names, address=base, length=len(b), sha256=digest(b)))

    packed(miniz, [3, 4])
    packed(miniz, [7, 8])
    packed(core, [306, 307, 309, 310])
    packed(std, [411, 416])
    packed(std, [886, 914])
    family, = {n.rsplit(".", 1)[0] for n in locations if n.endswith(".416")}

    def sequence(ordinals, reverse=False):
        sheets = []
        for n in ordinals:
            name = family + "." + str(n)
            i, = [i for i, s in enumerate(std.sections)
                  if s.startswith((".data.rel.ro.", ".rodata.")) and s.endswith(name)]
            sheets.append((name, i))
        anchor = sheets[-1 if reverse else 0][0]
        addr = q = lookup(2, anchor)
        require(addr and sheets == sorted(sheets, key=lambda t: t[1]), "section order " + anchor)
        if reverse:
            q -= sum(len(std.section(i)) for _, i in sheets[:-1])
        for name, i in sheets:
            require(q % std.sh[i][8] == 0, "neighbor alignment")
            locations[name] = q
            q += len(std.section(i))
        groups.append(dict(method="neighbor", anchor=anchor, address=addr,
                           names=[n for n, i in sheets], lengths=[len(std.section(i)) for n, i in sheets]))

    sequence([75, 77, 78])
    sequence([150, 153], True)
    sequence([152, 157], True)
    return locations, groups


def constant_bounds(witnesses, resolver, read):
    # Bound the mergeable 16-byte constants by disjoint code sites that actually reference this pool.
    sites = []
    for v, (r, o, i, _) in sorted(witnesses.items()):
        for p, k, a, (_, j, x, _) in sorted(o.fields[i]):
            if k != 2 or o.sections[j] != ".rodata.cst16":
                continue
            raw = o.section(j)[x:x+16]
            dest = v+p-a+struct.unpack_from("<i", read(r), p)[0]
            if dest % 16 or not resolver.ro.startswith(raw, dest-resolver.ro_va):
                continue
            sites.append(dict(start=v, offset=p, addend=a, address=dest, literal=raw.hex(),
                              sha256=r["target_body_sha256"], source_sha256=r["source_body_sha256"]))
    base = min(t["address"] for t in sites)
    limit = max(t["address"] for t in sites)
    require(limit-base < 65536, "separate constant pools")
    return dict(start=base, last=limit, bounds=[t for t in sites if t["address"] in (base, limit)])


def helpers(rows, frames, resolver, node, shift):
    """Identify disjoint helpers by complete FDE shape and check resolved references where available."""
    wanted = (0x5c75b60, 0x5c7d490, 0x5c7f3c0, 0x5c826c0, 0x5c98d30, 0x5c9af00,
              0x5ca53b0, 0x5ca9950, 0x5caaaa0)
    by_length = defaultdict(list)
    for a, b in frames.items():
        if a not in MEASURE:
            by_length[b-a].append(a)
    out = {}
    for v in wanted:
        _, o, i, _ = rows[v]
        unresolved = {r[1] for p, k, a, r in o.fields[i]
                      if o.sections[r[1]].startswith(".text.") and not T["options"](resolver, o, k, r)}
        j, = sorted(unresolved)
        b, fs = o.section(j), sorted(o.fields[j])
        opts = [T["options"](resolver, o, k, r) for p, k, a, r in fs]
        geo = [(p, k, a, x) for x, (p, k, a, r) in enumerate(fs)]
        require(all(b[p:p+4] == bytes(4) and k in (2, 4, 9) for p, k, a, x in geo), "helper fields")
        matches, fully = [], []
        for q in sorted(by_length[len(b)]):
            body = node[q+shift:q+shift+len(b)]
            reduced = bytearray(body)
            for p, k, a, x in geo:
                reduced[p:p+4] = bytes(4)
            if reduced != b:
                continue
            matches.append(q)
            if all(len(c) == 1 for c in opts) and U["place"](b, geo, q, [c[0] for c in opts]) == body:
                fully.append(q)
        candidates = fully if fully else matches
        require(candidates, "no helper " + hex(v))
        out[v] = dict(section=j, source_sha256=digest(b), length=len(b), source_fields=geo,
                      choices=opts, same_geometry=matches, linked=fully, candidates=candidates)
    # Two byte-identical sections with no operands occur twice, in compiler section order.
    left, right = out[0x5c7d490], out[0x5c7f3c0]
    require(len(left["linked"]) == 2 and left["linked"] == right["linked"] and
            left["section"] < right["section"] and left["source_sha256"] == right["source_sha256"]
            and rows[0x5c7d490][1] is rows[0x5c7f3c0][1], "duplicate helpers")
    left["candidates"], right["candidates"] = left["linked"][:1], right["linked"][1:]
    for r in out.values():
        q, = r["candidates"]
        r.update(address=q, sha256=digest(node[q+shift:q+shift+r["length"]]))
    return out


def select(v, o, k, ref, options, resolver, lookup, core, layout, bounds, tables, auxiliary):
    n = label(o, ref)
    j, x = ref[1], ref[2]
    if k == 2 and v in tables and tables[v]["section"] == j:
        return tables[v]["start"], "compiler switch table"
    if k == 2 and n in layout:
        return layout[n], "neighbor data"
    if k == 2 and o.sections[j] == ".rodata.cst16":
        b = o.section(j)[x:x+16]
        pos, = [q for q in range(bounds["start"], bounds["last"]+16, 16)
                if resolver.ro.startswith(b, q-resolver.ro_va)]
        return pos, "bounded 16-byte constants"
    if k == 2 and o.sections[j].startswith(".rodata..Lanon.") and len(o.section(j)) > 2048 and not o.fields[j]:
        b = o.section(j)
        require(resolver.ro.count(b) == 1, "unique conversion table")
        return resolver.ro_va+resolver.ro.index(b)+x, "large read-only table"
    if k == 9 and n.endswith(("17POWER_OF_FIVE_128", "14WHITESPACE_MAP")):
        s = core.sections.index(".rodata." + n)
        b = core.section(s)
        require(not core.fields[s] and resolver.ro.count(b) == 1, "core static")
        slot, = resolver.slots[resolver.ro_va+resolver.ro.index(b)]
        return slot, "named static GOT"
    if v in auxiliary and j == auxiliary[v]["section"]:
        address = auxiliary[v]["address"]
        if k == 9:
            address, = resolver.slots[address]
        return address, "disjoint helper"
    if len(options) == 1:
        return options[0], "import, anchor or data"
    return lookup(k, n), "other caller"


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
    layout, groups = literal_groups(rows, core, resolver, lookup)
    bounds = constant_bounds(witnesses, resolver, read)
    tables = jump_tables(rows, resolver)
    auxiliary = helpers(rows, frames, resolver, node, shift)
    prepared = {}
    for v in sorted(MEASURE):
        w, o, i, name = rows[v]
        selected, fields, bindings, details = {}, [], [], []
        for p, k, a, ref in sorted(o.fields[i]):
            key = k, ref
            if key not in selected:
                n = label(o, ref)
                options = T["options"](resolver, o, k, ref)
                q, method = select(v, o, k, ref, options, resolver, lookup, core, layout, bounds, tables, auxiliary)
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
                  previous_sha256=digest(previous),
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
