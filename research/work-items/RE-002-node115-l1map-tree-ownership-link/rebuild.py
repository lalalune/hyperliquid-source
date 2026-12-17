"""Independently bind the outer #115 BTree entry calls through disjoint caller paths."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
PAIRS = "RE-001-node115-l1map-pairs"


def study(previous, inner, prior, image, frames, measured, entries, candidates):
    require, digest = previous["require"], previous["digest"]
    links = prior["PREV"]["relative_relocations"](image)
    # Exclude every one of the 48 paired callers and all potential recursive bodies
    # from the reference census. Only independently linked inner functions can be
    # used later in the address lookup.
    blocked = previous["R"]["REVIEWED"] | set(candidates)
    sizes, body, inspect, references = previous["index"](image, frames, blocked)
    roots = {}
    for entry in entries:
        tree, = [f for f in entry["fields"] if f["role"] == "12insert_entry"]
        v, t = tree["destination"], entry["start"]
        if v not in measured:
            continue
        require(sizes[t] == 332 and digest(body(t)) == entry["sha256"] and
                (tree["offset"]-1, v) in inspect(t)[0], "direct tree dispatch")
        roots[t] = v
    require(len(roots) == len(measured) == 14, "dispatch cohort")
    found = references(roots)
    groups, paths = defaultdict(list), {}
    for root, v in sorted(roots.items()):
        witnesses, choices = [], set()
        for site in found[root]:
            caller, pos = site["start"], site["instruction"]
            for pc, t in inspect(caller)[0]:
                if not (0 < pos-pc <= 24 and sizes[t] in (984, 1192)):
                    continue
                owners = {q for _, q in inspect(t)[0] if sizes[q] in (308, 388)}
                for owner in sorted(owners):
                    edges, _, constants = inspect(owner)
                    if constants.count(56) < 2:
                        continue
                    for at, q in edges:
                        if sizes[q] not in (155, 171, 298) or inspect(q)[1][:3] != [24, 32, 40]:
                            continue
                        choices.add(q)
                        witnesses.append(dict(**site, prior_call=pc, helper=t, helper_sha256=digest(body(t)),
                                              owner_calls=[p for p, dst in inspect(t)[0] if dst == owner],
                                              owner=owner, owner_sha256=digest(body(owner)),
                                              tuple_call=at, tuple=q, tuple_sha256=digest(body(q))))
        require(len(choices) == 1, f"dispatch path {v:x} {choices}")
        q, = choices
        disp, signature = inner["signature"](q, body)
        require(disp == 24, "tuple field offset")
        n = sizes[q] - int(sizes[q] == 298)
        paths[v] = dict(dispatch=root, dispatch_sha256=digest(body(root)), paths=witnesses)
        groups[n, signature].append((q, v))

    pool = defaultdict(list)
    for t, n in sizes.items():
        if n not in (155, 171, 297):
            continue
        desc = inner["signature"](t, body)
        if desc and desc[0] == 0 and (n, desc[1]) in groups:
            pool[n, desc[1]].append(t)
    inbound = references(set().union(*pool.values()))
    allocated = set(links.values())
    for key, group in groups.items():
        # An element definition is used by a separate complete 1508/2240-byte operation.
        choices = sorted(t for t in pool[key] if any(x["length"] in (1508, 2240) for x in inbound[t]))
        local = sorted(t for t in pool[key] if abs(t-group[0][1]) < 0x80000)
        require(len(choices) == len(group), f"external cleanup ranks {group} {choices}")
        for rank, ((q, v), first) in enumerate(zip(sorted(group), choices)):
            if len(local) in (1, len(group)):
                second = local[0] if len(local) == 1 else local[rank]
                rule = "unique local" if len(local) == 1 else "local rank"
            else:
                # In the middle group exclude address-taken definitions and calls
                # from unrelated specializations. One pair shares a 488-byte owner.
                shared = {r["length"] for r in inbound[first]}
                options = [t for t in local if t not in allocated and
                           (not inbound[t] or shared & {r["length"] for r in inbound[t]})]
                require(len(options) == 1, f"local cleanup ownership {v:x} {options}")
                second, = options
                rule = "independent owner or no outside caller"
            require(second != first, "distinct cleanup owners")
            paths[v].update(first=first, second=second, rank=rank, first_options=choices,
                            second_options=local, local_rule=rule)
    evidence = {t: dict(length=sizes[t], sha256=digest(body(t)), incoming=inbound[t],
                        address_taken=t in allocated) for ts in pool.values() for t in sorted(ts)}
    return paths, evidence


def recursion(root, objects, prior, image, frames, measured, paths, inner, previous, starts):
    T, U, require, digest = [inner[k] for k in ("T", "U", "require", "digest")]
    blocked = previous["R"]["REVIEWED"]
    def read(v):
        require(v not in blocked, "paired helper used during prediction")
        return prior["read_va"](image, v, frames[v]["end"]-v)

    names = {r["fields"][0][3] for r in measured.values()}
    label, = names
    require("16insert_recursing17h" in label, "recursive symbol")
    bodies = []
    for path in sorted(objects.glob("probe.probe.*.rcgu.o")):
        obj = U["Object"](path.read_bytes())
        for name, i in obj.functions.items():
            if T["canonical"](name) == label:
                bodies.append((obj, i, path))
    (obj, i, path), = bodies
    source = obj.section(i)
    owner = prior["NAME"]["Object"](path.read_bytes())
    sym, = [s for s in owner.syms if s[1] == 2 and s[2] == i and s[4] == len(source)]
    require(len(source) == 4184 and owner.symbol_bytes(sym) == source, "complete recursive definition")
    links = prior["PREV"]["relative_relocations"](image)
    cleanup = inner["cleanups"]({v: dict(references=dict(external_drop=dict(destination=path["first"])))
                                 for v, path in paths.items()}, frames, read)
    earlier = (T["HERE"] / "linked-comparison.json").read_bytes()
    imports = json.loads(earlier)
    std, thin = [(U[k] / "census.json").read_bytes() for k in ("STD", "THIN")]
    require(imports["target_sha256"] == T["S"]["TARGET"] and imports["census_sha256"] == digest(thin)
            and imports["sysroot_sha256"] == digest(std), "fixed bindings")
    anchors = U["anchor_table"](json.loads(std), json.loads(thin))
    fixed = imports["fixed_bindings"]
    resolver = U["Resolver"](image, anchors, lambda r: read(r["start"]), fixed["_Unwind_Resume"])
    for name, q in fixed.items():
        if name.startswith("_rjem_"):
            require(links.get(q) is not None, "allocator slot")
            resolver.slots[name] = [q]
    groups = inner["payloads"](obj, i, resolver)
    fields = [(p, k, a, inner["label"](obj, f)) for p, k, a, f in sorted(obj.fields[i])]
    require(len(fields) == 57, "recursive relocation count")
    matches, order = {}, {}
    for v, r in sorted(measured.items()):
        # Only previously independently placed fields can anchor the literals.
        location, = [q for (p, k, a, name), q in zip(r["fields"], r["bindings"]) if p == 332 and k == 2]
        error, = [q for (p, k, a, name), q in zip(r["fields"], r["bindings"]) if "18handle_alloc_error" in name]
        first = paths[v]["first"]
        order.setdefault(location, inner["locations"](groups, location))
        slots = []
        for (p, k, a, name), (_, _, _, f) in zip(fields, sorted(obj.fields[i])):
            if k == 2:
                q = order[location][int(name.split(".")[-1])]
            elif k == 4 and name != "_Unwind_Resume":
                require("drop_in_place" in name, "recursive cleanup roles")
                q = cleanup[first]["tuple"] if "$RP$" in name else first
            elif "18handle_alloc_error" in name:
                q = error
            elif name in fixed:
                q = fixed[name]
                if name in ("memcpy", "memmove"):
                    require(resolver.slots[name] == [q], "memory import")
            else:
                q, = T["options"](resolver, obj, k, f)
            slots.append(q)
        # Each independently bound complete helper must have a unique FDE. No
        # outer call displacement is inspected when locating its definition.
        hits = []
        for t in starts:
            code = previous["place"](t, source, fields, slots)
            if code == read(t):
                hits.append((t, digest(code)))
        require(len(hits) == 1, f"whole recursive definition {v:x} {hits}")
        (t, sha), = hits
        profile = prior["profile"](image, frames[t], owner, sym, links)
        matches[v] = dict(start=t, sha256=sha, bindings=slots, unwind=profile)
    require(len({m["start"] for m in matches.values()}) == len(measured), "distinct recursive helpers")
    return dict(source_sha256=digest(source), symbol=label, fields=fields, starts=starts,
                matches=matches, locations=order, cleanups=cleanup, sysroot_sha256=digest(earlier))

def generate(root, objects, prior, image):
    base = root.parent
    inner = runpy.run_path(str(base / "RE-002-node115-l1map-insert-recursing-link" / "rebuild.py"))
    previous = runpy.run_path(str(base / "RE-002-node115-l1map-queue-cleanups-link" / "rebuild.py"))
    R, require, digest, place = [previous[k] for k in ("R", "require", "digest", "place")]
    require(digest(image) == R["A"]["TARGET"], "node #115 target")
    doc, rows, inputs, entries = R["load"](root, objects, prior)
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    comparison = (previous["PREV"] / "partial-comparison.json").read_bytes()
    data = json.loads(comparison)
    measured = {r["start"]: r for r in data["records"] if r["length"] == 393}
    require(data["target_sha256"] == R["A"]["TARGET"] and doc == data["parent_sha256"]
            and len(measured) == 14, "tree cohort")
    for v, r in measured.items():
        source, fields = inputs[v][2:]
        require([p for (p, k, a, name), slot in zip(fields, r["bindings"]) if slot is None] == [90, 356, 375]
                and digest(place(v, source, fields, r["bindings"])) == r["sha256"], "partial source")
    starts = sorted(v for v, f in frames.items() if f["end"]-v == 4184)
    paths, evidence = study(previous, inner, prior, image, frames, measured, entries, starts)
    child = recursion(root, objects, prior, image, frames, measured, paths, inner, previous, starts)

    plans = {}
    for v, r in sorted(measured.items()):
        raw, fields = inputs[v][2:]
        actual = {90: child["matches"][v]["start"], 356: paths[v]["first"], 375: paths[v]["second"]}
        bindings = [actual.get(f[0], q) for f, q in zip(fields, r["bindings"])]
        plans[v] = place(v, raw, fields, bindings), bindings
    links = prior["PREV"]["relative_relocations"](image)
    archive, sources, records = bytearray(), bytearray(), []
    for v, (linked, slots) in plans.items():
        r = measured[v]
        obj, sym, raw, fields = inputs[v]
        native = prior["read_va"](image, v, frames[v]["end"]-v)
        require(linked == native and digest(linked) == r["target_sha256"] and
                prior["read_va"](image, v+1, len(raw)) != linked, f"tree placement {v:x}")
        controls, alternates = [], []
        for i, (p, k, a, name) in enumerate(fields):
            alternative = slots.copy()
            alternative[i] += 8
            bad = place(v, raw, fields, alternative)
            controls.append(sum(a != b for a, b in zip(native, bad)))
            if p not in (90, 356, 375):
                continue
            others = {90: starts, 356: paths[v]["first_options"], 375: paths[v]["second_options"]}[p]
            for q in others:
                if q == slots[i]:
                    continue
                alternative[i] = q
                bad = place(v, raw, fields, alternative)
                diff = sum(a != b for a, b in zip(native, bad))
                require(diff, "unrejected alternate")
                alternates.append(dict(field=p, address=q, differences=diff))
        require(all(controls), "binding controls")
        unwind = prior["profile"](image, frames[v], obj, sym, links)
        require(unwind == r["unwind"], "original frame")
        records.append(dict(id=r["id"], start=v, length=len(raw), end=v+len(raw), source_symbol=r["source_symbol"],
                            dependency="rust-alloc", source_sha256=digest(raw), source_offset=len(archive),
                            offset=len(archive), sha256=digest(linked), fields=fields, bindings=slots,
                            before_raw_equal_bytes=r["before_raw_equal_bytes"], partial_equal_bytes=r["raw_equal_bytes"],
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            alternates=alternates, unwind=unwind))
        archive.extend(linked)
        sources.extend(raw)
    report = dict(target_sha256=R["A"]["TARGET"], target="node115", source_sha256=digest(sources),
                  previous_sha256=digest(comparison), linked_sha256=digest(archive), bytes=len(archive),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  partial_equal_bytes=sum(r["partial_equal_bytes"] for r in records), paths=paths,
                  cleanup_evidence=evidence, recursive_helper=child)
    return {"source-code.bin": sources, "linked-code.bin": archive,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve() / PAIRS
    prior = runpy.run_path(str(root / "rebuild.py"))
    r = runpy.run_path(str(root.parent / "RE-002-node115-l1map-helper-bindings-link" / "rebuild.py"))
    digest, require, C = r["digest"], r["require"], r["C"]
    require(digest((root / "rebuild.py").read_bytes()) == r["PROFILE"], "L1Map replay identity")
    with tempfile.TemporaryDirectory() as tmp, (C["ROOT"] / C["TARGET"]).open("rb") as fh:
        objects = args.objects or Path(tmp)
        if not args.objects:
            prior["build"](objects)
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(root, objects.resolve(), prior, image)
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()
