"""Relocate ThinLTO sysroot FDEs via independent compiler tables, data neighbors and calls."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
T = runpy.run_path(str(HERE.parent / "RE-002-node115-sysroot-thin-link/rebuild.py"))
U, S, C, require, digest = [T[k] for k in ("U", "S", "C", "require", "digest")]
SHARED = HERE.parent / "RE-002-node115-sysroot-shared-bindings-link"
MEASURE = {
    0x1686bd0, 0x16873d0, 0x16891d0, 0x1689750, 0x17721c0, 0x1772ce9, 0x1772d0f, 0x1772e78,
    0x4756d10, 0x475a0d7, 0x475a659, 0x5baae90, 0x5c70da0, 0x5c71ce0, 0x5c72630, 0x5c736b0,
    0x5c73f40, 0x5c77d50, 0x5c827c0, 0x5c89580, 0x5c8bac0, 0x5c907d0, 0x5c944e0, 0x5c95030,
    0x5c95970, 0x5c96b20, 0x5ca5d80, 0x5ca6200, 0x5ca6f00, 0x5caa0a0, 0x5caa170, 0x5caad60,
}


class Resolver(U["Resolver"]):
    def verify_anchor(self, name):
        _, r = self.anchors[name]
        if r["start"] in MEASURE:
            self.assigned[name] = r["start"]
            return r["start"]
        return super().verify_anchor(name)


def label(o, ref):
    s = ref[0] or o.sections[ref[1]].removeprefix(".text.").removeprefix("unlikely.").removeprefix("cold.")
    s = T["canonical"](s)
    m = re.fullmatch(r".*anon[.]([0-9a-f]{32}[.][0-9]+)", s)
    return ".Lanon." + m[1] if m else s


def source(deps, std, thin, prior, shared):
    libdir = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir",
                                           "--target", "x86_64-unknown-linux-gnu"], text=True).strip())
    members = U["objects"](libdir, std)
    table, meta = {}, {}
    rows, witnesses = {}, {}
    for r in thin["records"]:
        v = r["start"]
        identifier = f"node115-thinlto-{v:x}"
        if identifier not in prior["deferred"] or "rustc_demangle" in r["cgu"]:
            continue
        suffix = r["cgu"].split(".", 1)[1]
        if suffix not in table:
            path, = list(sorted(deps.glob("*hl_w12_coll*." + suffix)))
            blob = path.read_bytes()
            o = U["Object"](blob)
            table[suffix] = o, {T["canonical"](n): i for n, i in o.functions.items()}
            meta[suffix] = digest(blob)
        o, names = table[suffix]
        name = T["canonical"](r["symbol"])
        rows[v] = dict(r, id=identifier), o, names[name], name
    require(len(rows) == 58 and MEASURE <= rows.keys(), "ThinLTO remainder")
    for r in std["records"]:
        v = r["start"]
        if v in shared["deferred"]:
            o = members[r["member"]]
            witnesses[v] = r, o, o.functions[r["symbol"]], r["symbol"]
    require(len(witnesses) == 93 and witnesses.keys().isdisjoint(rows), "earlier witness cohort")
    for r, o, i, _ in [*rows.values(), *witnesses.values()]:
        raw, refs = o.section(i), sorted(o.fields[i])
        geometry = [(f["offset"], f["kind"], f["addend"]) for f in r["relocations"]]
        require(len(raw) == r["end"] - r["start"] and digest(raw) == r["source_body_sha256"] and
                [f[:3] for f in refs] == geometry, "original object")
        require(all(k in (2, 4, 9) and raw[p:p+4] == bytes(4) for p, k, a, ref in refs), "zero source fields")
    witnesses.update({v: row for v, row in rows.items() if v not in MEASURE})
    core, = [o for m, o in members.items() if m.startswith("core-")]
    return rows, witnesses, meta, core


def observe(witnesses, read):
    calls, used = defaultdict(list), {}
    for v, (r, o, i, sym) in sorted(witnesses.items()):
        raw, b = o.section(i), read(r)
        require(v not in MEASURE and digest(b) == r["target_body_sha256"] and
                C["compare"](raw, b, r["relocations"])["relocation_qualified"], "held-out witness")
        for p, k, a, ref in sorted(o.fields[i]):
            name = label(o, ref)
            if name.startswith(("_R", "_rjem_", ".Lanon.", ".data._R", ".bss._R")):
                addr = v + p - a + struct.unpack_from("<i", b, p)[0]
                calls[k, name].append((v, p, a, addr))

    def lookup(k, name):
        sites = calls[k, name]
        addresses = {q for v, p, a, q in sites}
        if len(addresses) != 1:
            return None
        for v, p, a, q in sites:
            r, o, i, sym = witnesses[v]
            report = used.setdefault(v, dict(source_symbol=sym, length=r["end"]-v, sha256=r["target_body_sha256"],
                                             source_sha256=r["source_body_sha256"], sites=[]))
            site = dict(offset=p, kind=k, addend=a, symbol=name, address=q)
            if site not in report["sites"]:
                report["sites"].append(site)
        return next(iter(addresses))

    return lookup, used


def neighbors(rows, core, resolver, lookup):
    placements, proof = {}, []
    g = rows[0x17721c0][1]
    std = rows[0x5c70da0][1]
    miniz = rows[0x475a0d7][1]

    def sequence(o, ordinals):
        sections = []
        for n in ordinals:
            i, = [j for j, s in enumerate(o.sections)
                  if s.startswith((".rodata..Lanon.", ".data.rel.ro..Lanon.")) and s.endswith("." + str(n))]
            sections.append((label(o, ("", i, 0, 0)), i))
        require(all(x[1] < y[1] for x, y in zip(sections, sections[1:])), "source order")
        return sections

    def packed(o, ordinals):
        parts = sequence(o, ordinals)
        require(all(o.sections[i].startswith(".rodata.") and not o.fields[i] for _, i in parts), "literals")
        data = b"".join(o.section(i) for _, i in parts)
        require(resolver.ro.count(data) == 1, "unique packed payload")
        start = at = resolver.ro_va + resolver.ro.index(data)
        for name, i in parts:
            require(at % o.sh[i][8] == 0, "data alignment")
            placements[name] = at
            at += len(o.section(i))
        proof.append(dict(method="unique packed literals", start=start, length=len(data), sha256=digest(data),
                          symbols=[n for n, i in parts]))

    def neighbors_of(o, ordinals, anchor, reverse=False):
        parts = sequence(o, ordinals)
        family = parts[0][0].rsplit(".", 1)[0]
        name = family + "." + str(anchor)
        q = lookup(2, name)
        require(q is not None, "no adjacent reference " + name)
        at = q - sum(len(o.section(i)) for n, i in parts) if reverse else q
        start = at
        for n, i in parts:
            require(at % o.sh[i][8] == 0 and n.rsplit(".", 1)[0] == family, "source group")
            placements[n] = at
            at += len(o.section(i))
        proof.append(dict(method="section order", anchor=name, address=q, start=start, length=at-start,
                          symbols=[n for n, i in parts]))

    packed(core, [281, 282, 285])
    packed(g, [7, 1591])
    packed(miniz, [7, 8])
    neighbors_of(g, [6, 8, 10], 748, True)
    neighbors_of(g, [1592, 1593], 1766, True)
    neighbors_of(std, [0, 11, 14], 0)
    neighbors_of(std, [10, 13, 15], 10)
    neighbors_of(std, [337, 352], 337)
    neighbors_of(std, [340, 341, 342, 343, 344, 346, 347, 353], 340)
    return placements, proof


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
    require(sum(map(len, todo.values())) == 7, "switch count")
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
    require(len(tables) == 7, "missing switch table")
    return tables


def debug_alias(rows, shared, read, std):
    v = 0x16891d0
    _, o, i, _ = rows[v]
    j, = {r[1] for _, k, _, r in o.fields[i] if k == 4}
    raw = o.section(j)
    r, = [r for r in shared["records"] if r["source_sha256"] == digest(raw)]
    a = int(r["id"].rsplit("-", 1)[1], 16)
    w, = [w for w in std["records"] if w["start"] == a]
    code = (SHARED / "linked-code.bin").read_bytes()
    require(a not in MEASURE and digest(code) == shared["linked_sha256"] and
            code[r["offset"]:r["offset"]+len(raw)] == read(w) and
            [f[:3] for f in r["fields"]] == [[p, k, b] for p, k, b, _ in sorted(o.fields[j])], "earlier alternate callee")
    return dict(address=a, source_sha256=digest(raw), sha256=r["sha256"], symbol=r["source_symbol"])


def generate(deps, node):
    require(digest(node) == S["TARGET"], "wrong node #115")
    earlier = (T["HERE"] / "linked-comparison.json").read_bytes()
    shared_data = (SHARED / "linked-comparison.json").read_bytes()
    prior, shared = json.loads(earlier), json.loads(shared_data)
    std, thin = [(U[k] / "census.json").read_bytes() for k in ("STD", "THIN")]
    require(prior["target_sha256"] == shared["target_sha256"] == S["TARGET"] and
            prior["census_sha256"] == digest(thin) and prior["sysroot_sha256"] == digest(std), "prior inputs")
    std, thin = json.loads(std), json.loads(thin)
    rows, witnesses, inputs, core = source(deps, std, thin, prior, shared)
    sections = {s["name"]: s for s in C["sections"](node)}
    shift = sections[".text"]["offset"] - sections[".text"]["address"]
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}
    require(all(frames[v] == w["end"] for v, (w, o, i, n) in {**rows, **witnesses}.items()), "FDE extents")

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
    lookup, owners = observe(witnesses, read)
    layout, groups = neighbors(rows, core, resolver, lookup)
    tables = jump_tables(rows, resolver)
    alias = debug_alias(rows, shared, read, std)
    prepared = {}
    for v in sorted(MEASURE):
        w, o, i, name = rows[v]
        selected, fields, bindings, details = {}, [], [], []
        for p, k, a, ref in sorted(o.fields[i]):
            key = k, ref
            if key not in selected:
                n = label(o, ref)
                options = T["options"](resolver, o, k, ref)
                if v == 0x16891d0 and k == 4:
                    require(len(options) == 1 and options[0] != alias["address"], "symbol-only control")
                    q, method = alias["address"], "same object body"
                elif k == 2 and v in tables and ref[1] == tables[v]["section"]:
                    q, method = tables[v]["start"], "compiler switch table"
                elif k == 2 and n in layout:
                    q, method = layout[n], "neighbor data"
                elif len(options) == 1:
                    q, method = options[0], "import, anchor or data"
                else:
                    q, method = lookup(k, n), "other caller"
                require(q is not None and (method == "same object body" or not options or q in options),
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
            if details[j]["method"] == "same object body":
                alt[j] = details[j]["source_options"][0]
                control = U["place"](raw, fields, v, alt)
                alias["symbol_only_mismatches"] = sum(a != b for a, b in zip(control, target))
        require(all(wrong), "corruption control")
        records.append(dict(id=w["id"], dependency=w["dependency"], source_symbol=name, fields=fields,
                            source_sha256=digest(raw), offset=len(code), length=len(raw), sha256=digest(linked),
                            references=details, bindings=bindings, candidate_count=1,
                            before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                            wrong_binding_mismatches=wrong[0], wrong_per_reference=wrong))
        code.extend(linked)
    require(alias["symbol_only_mismatches"] > 0, "alias negative")
    report = dict(mode="linked", target_sha256=S["TARGET"], linked_sha256=digest(code), bytes=len(code),
                  raw_equal_before=sum(x["before_raw_equal_bytes"] for x in records), records=records,
                  earlier_sha256=digest(earlier), shared_sha256=digest(shared_data), inputs=inputs,
                  internal_anchors=resolver.assigned, external_anchors=resolver.used, witnesses=owners,
                  groups=groups, tables=tables, alias_control=alias,
                  deferred=[rows[v][0]["id"] for v in sorted(rows.keys()-MEASURE)])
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
