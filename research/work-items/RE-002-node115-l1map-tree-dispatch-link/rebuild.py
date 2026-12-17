"""Place earlier BTree entry helpers using paired dispatcher and recursive user roles."""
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
COHORT = (
    0x26d5700, 0x26d63f0, 0x26d9ef0, 0x26ddf50, 0x26dedf0,
    0x3705680, 0x370da30, 0x370eae0, 0x370ef60, 0x3711220, 0x3711560, 0x3711ad0,
    0x51eddf0, 0x51ef3c0, 0x51f0760, 0x51f10b0, 0x51f3420,
)
IDS = {v: f"node115-coll-w12-{v:x}" for v in COHORT}


def generate(root, objects, prior, image):
    base = root.parent
    inner = runpy.run_path(str(base / "RE-002-node115-l1map-insert-recursing-link" / "rebuild.py"))
    X = runpy.run_path(str(base / "RE-002-node115-l1map-queue-cleanups-link" / "rebuild.py"))
    R, require, digest, place = [X[k] for k in ("R", "require", "digest", "place")]
    T, U = inner["T"], inner["U"]
    require(digest(image) == R["A"]["TARGET"], "node #115 target")
    doc, rows, inputs, entries = R["load"](root, objects, prior)
    links = prior["PREV"]["relative_relocations"](image)
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    blocked = R["REVIEWED"] | IDS.keys()
    sizes, body, inspect, incoming = X["index"](image, frames, blocked)
    # Rebuild all shared references from surviving paired tree entries only.
    shared, literals = defaultdict(set), defaultdict(set)
    peers = {}
    for v in sorted(rows.keys()-blocked):
        if "12insert_entry17h" not in rows[v]["symbol"]:
            continue
        obj, sym, raw, fields = inputs[v]
        b = body(v)
        bindings = [v+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, name in fields]
        require(place(v, raw, fields, bindings) == b and digest(b) == rows[v]["target_sha256"],
                "disjoint paired entry")
        peers[v] = dict(sha256=digest(b), length=sizes[v], fields=fields, bindings=bindings)
        for (_, k, _, name), q in zip(fields, bindings):
            if k == 2:
                literals[v >> 20, name].add(q)
            if k == 9 or name == "_Unwind_Resume":
                shared[name].add(q)
    require(all(len(ss) == 1 for ss in [*shared.values(), *literals.values()]), "disagreeing peers")
    common = {name: next(iter(ss)) for name, ss in shared.items()}
    earlier = (T["HERE"] / "linked-comparison.json").read_bytes()
    imports = json.loads(earlier)
    std, thin = [(U[k] / "census.json").read_bytes() for k in ("STD", "THIN")]
    require(imports["target_sha256"] == T["S"]["TARGET"] and imports["census_sha256"] == digest(thin)
            and imports["sysroot_sha256"] == digest(std), "sysroot witness")
    anchors = U["anchor_table"](json.loads(std), json.loads(thin))
    fixed = imports["fixed_bindings"]
    resolver = U["Resolver"](image, anchors, lambda r: body(r["start"]), fixed["_Unwind_Resume"])
    for name, q in fixed.items():
        if name.startswith("_rjem_"):
            require(links.get(q) is not None, "allocator binding")
            resolver.slots[name] = [q]
    for name, q in common.items():
        if name in fixed:
            require(q == fixed[name], "shared import")
        if name != "_Unwind_Resume":
            require(links[q] in frames, "GOT witness")
    definitions = {}
    desired = {inputs[v][3][0][3] for v in IDS}
    for path in sorted(objects.glob("probe.probe.*.rcgu.o")):
        obj = U["Object"](path.read_bytes())
        for label, i in obj.functions.items():
            name = T["canonical"](label)
            if name in desired:
                require(name not in definitions, "duplicate specialization")
                definitions[name] = obj, i
    require(definitions.keys() == desired, "compiler recursive definitions")

    def data_slot(v, obj, sym, j, name):
        q, = literals[v >> 20, name]
        ref = obj.rels(sym[2])[j][3]
        content = obj.section(ref[2])
        if obj.rels(ref[2]):
            (p, kind, add, file), = obj.rels(ref[2])
            path = obj.section(file[2])
            require((p, kind, add) == (0, 1, 0) and len(content) == 24 and
                    prior["read_va"](image, q+8, 16) == content[8:] and
                    prior["read_va"](image, links[q], len(path)) == path, "source Location")
        else:
            require(prior["read_va"](image, q, len(content)) == content, "source literal")
        return q

    pool, matches, layouts = {}, {}, defaultdict(list)
    for name, (obj, i) in definitions.items():
        raw = obj.section(i)
        fields = [(p, k, a, inner["label"](obj, f)) for p, k, a, f in sorted(obj.fields[i])]
        for t, n in sizes.items():
            if n != len(raw):
                continue
            cmp = bytearray(body(t))
            for p, k, a, sym in fields:
                cmp[p:p+4] = bytes(4)
            if cmp == raw:
                layouts[name].append(t)
        pool[name] = dict(length=len(raw), source_sha256=digest(raw), fields=fields)
    for v in sorted(IDS):
        raw, fs = inputs[v][2:]
        variants = {r["symbol"]: inputs[t][3][0][3] for t, r in rows.items() if t in IDS
                    and inputs[t][2] == raw and inputs[t][3][1:] == fs[1:]}
        options = {n: sorted(q for q in layouts[n] if 0 < v-q < 0x1000000) for n in variants.values()}
        require(any(options.values()), f"no source shape {v:x}")
        matches[v] = dict(options=options, variants=variants)
    calls = incoming({q for item in matches.values() for opts in item["options"].values() for q in opts})
    parents = incoming({x["start"] for refs in calls.values() for x in refs} | IDS.keys())

    def secondary(t):
        return [s["length"] for u in calls[t] for s in parents[u["start"]]]

    def growth(queue, witness):
        _, _, raw, fs = inputs[witness]
        b = body(queue)
        bindings = [queue+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, name in fs]
        require(place(queue, raw, fs, bindings) == b and bindings[1] == bindings[2]
                and sizes[links[bindings[0]]] == 152, "paired queue")
        return bindings[0]

    routing = {}
    for r in entries:
        tree, = [f for f in r["fields"] if f["role"] == "12insert_entry"]
        v = tree["destination"]
        if v not in IDS:
            continue
        qref, = [f for f in r["fields"] if f["role"] == "10insert_mut"]
        q, owner = qref["destination"], r["start"]
        require(digest(body(owner)) == r["sha256"] and
                all((f["offset"]-1, f["destination"]) in inspect(owner)[0] for f in (tree, qref)),
                "paired dispatch edges")
        route = routing[v] = dict(dispatch=owner, queue=q, sha256=r["sha256"],
                                  dispatch_length=sizes[owner], dispatch_source=r["source_sha256"])
        if sizes[v] == 295:
            require(sizes[owner] == 255 and sizes[q] == 254, "295-byte role")
            route.update(growth=growth(q, q), queue_sha256=digest(body(q)))
        else:
            require(sizes[v] == 263 and sizes[owner] == 206 and sizes[q] == 271, "263-byte role")
    require(routing.keys() == IDS.keys() and len({r["dispatch_source"] for r in routing.values()}) == 2,
            "two parent shapes")

    def choose(v, role, eligible):
        selected, = eligible
        routing[v].update(method=role, predicted=selected)

    # Derive the growth-to-recursion order in the original region.
    # A second dispatcher supplies a role outside the measured group.
    first, = {tuple(next(iter(matches[v]["options"].values()))) for v in IDS
              if v >> 20 == 0x26 and sizes[v] == 295}
    last, = [q for q in first if 545 in secondary(q)]
    dispatch, = [x["start"] for c in calls[last] for x in parents[c["start"]] if x["length"] == 545]
    queue, = [t for p, t in inspect(dispatch)[0] if sizes[t] == 254]
    alternate = growth(queue, 0x24bca10)
    source_roles = {alternate: last}
    original = dict(dispatch=dispatch, dispatch_sha256=digest(body(dispatch)), queue=queue,
                    queue_sha256=digest(body(queue)), slot=alternate, callee=last)
    for v in COHORT:
        route = routing[v]
        area = v >> 20
        opts, = matches[v]["options"].values()
        if sizes[v] == 263:
            if area == 0x37:
                choose(v, "clustered 1085-byte users", [t for t in opts if secondary(t).count(1085) == 3])
            elif len(parents[v]) == 2:
                require(any(x["length"] in (279, 289) for x in parents[v]), "second entry role")
                choose(v, "second entry, 1085-byte user", [t for t in opts if 1085 in secondary(t)])
            else:
                require(len(parents[v]) == 1, "single 206-byte entry")
                choose(v, "single dispatch, 1110-byte user", [t for t in opts if 1110 in secondary(t)])
        elif area == 0x26:
            if len(parents[v]) >= 3:
                choose(v, "dedicated recursive copy", [t for t in opts if not calls[t]])
            else:
                choose(v, "shared with 1252-byte user", [t for t in opts if 1252 in secondary(t)])
            source_roles[route["growth"]] = route["predicted"]
        elif area == 0x37:
            if route["growth"] in source_roles:
                choose(v, "reused growth, inline user", [t for t in opts if
                       any(r["length"] == 10761 for r in calls[t])])
            else:
                choose(v, "fresh growth, local copy", [t for t in opts if not calls[t]])
        else:
            require(area == 0x51 and route["growth"] in source_roles, "unmapped third-region alias")
            # Two copies with no external calls. The participating roles
            # occupy the first and last places in the original region.
            free = sorted(t for t in opts if not calls[t])
            require(len(free) == 2, "two disjoint copies")
            prior_target = source_roles[route["growth"]]
            rank = (first[0], first[-1]).index(prior_target)
            choose(v, "cross-region order of free copies", [free[rank]])

    for v, item in matches.items():
        name, = item["options"]
        callee = routing[v]["predicted"]
        item.update(selected=name, callee=callee)
        obj, i = definitions[name]
        order = inner["locations"](inner["payloads"](obj, i, resolver),
                                   next(iter(literals[v >> 20, "anon.unit.4"])))
        slots = []
        for (_, k, a, f), (p, _, _, label) in zip(sorted(obj.fields[i]), pool[name]["fields"]):
            if k == 2:
                q = order[int(label.split(".")[-1])]
            elif label in common:
                q = common[label]
            elif label in fixed:
                q = fixed[label]
            else:
                q, = T["options"](resolver, obj, k, f)
                require(common.setdefault(label, q) == q, "unique sysroot binding")
            slots.append(q)
        code = place(callee, obj.section(i), pool[name]["fields"], slots)
        require(code == body(callee), f"recursive binding {v:x}")
        item.update(helper_sha256=digest(code), helper_bindings=slots)

    plans = {}
    for v, item in matches.items():
        variant, = [sym for sym, n in item["variants"].items() if n == item["selected"]]
        owner = next(t for t in IDS if rows[t]["symbol"] == variant and inputs[t][2] == inputs[v][2])
        obj, sym, raw, fields = inputs[owner]
        slots = []
        for idx, (p, k, a, name) in enumerate(fields):
            if k == 2:
                q = data_slot(v, obj, sym, idx, name)
            elif name == item["selected"]:
                q = item["callee"]
            else:
                q = common[name]
            slots.append(q)
        plans[v] = place(v, raw, fields, slots), slots, owner

    archive, sources, records = bytearray(), bytearray(), []
    for v, (linked, slots, owner) in sorted(plans.items()):
        r = rows[v]
        obj, sym, raw, fields = inputs[owner]
        native = prior["read_va"](image, v, sizes[v])
        require(linked == native and digest(linked) == r["target_sha256"] and
                prior["read_va"](image, v+1, len(raw)) != linked, f"entry comparison {v:x}")
        controls, alternates = [], []
        for i, q in enumerate(slots):
            alt = slots.copy()
            alt[i] += 8
            bad = place(v, raw, fields, alt)
            controls.append(sum(a != b for a, b in zip(native, bad)))
        for q in sorted(set().union(*matches[v]["options"].values()) - {slots[0]}):
            bad = place(v, raw, fields, [q, *slots[1:]])
            alternates.append(dict(callee=q, differences=sum(a != b for a, b in zip(native, bad))))
        require(all(controls) and all(x["differences"] for x in alternates), "negative controls")
        unwind = prior["profile"](image, frames[v], obj, sym, links)
        require(unwind["target_fde"] == r["unwind"]["target_fde"], "frame identity")
        records.append(dict(id=IDS[v], start=v, length=len(raw), end=v+len(raw), source_symbol=rows[owner]["symbol"],
                            parent_symbol=r["symbol"], dependency="rust-alloc", source_sha256=digest(raw),
                            source_offset=len(archive), offset=len(archive), sha256=digest(linked),
                            fields=fields, bindings=slots, before_raw_equal_bytes=sum(a == b for a,b in zip(raw,native)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            alternates=alternates, unwind=unwind))
        archive.extend(linked)
        sources.extend(raw)
    report = dict(target_sha256=R["A"]["TARGET"], target="node115", source_sha256=digest(sources),
                  parent_sha256=doc, linked_sha256=digest(archive), bytes=len(archive),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  peers=peers, parents=parents, routes=routing, original=original,
                  definitions=pool, helpers=matches,
                  callers=calls, shared=common, sysroot_sha256=digest(earlier))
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
