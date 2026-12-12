"""Place earlier BTree entry helpers from sibling queue destructor roles."""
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
COHORT = {
    "btree-once-w12": (0x26d8740, 0x51f2460),
    "w4-thinlto-rust-alloc": (0x26da620, 0x51f4100),
}
IDS = {v: f"node115-{tag}-{v:x}" for tag, members in COHORT.items() for v in members}


def generate(root, objects, prior, image):
    base = root.parent
    inner = runpy.run_path(str(base / "RE-002-node115-l1map-insert-recursing-link" / "rebuild.py"))
    X = runpy.run_path(str(base / "RE-002-node115-l1map-queue-cleanups-link" / "rebuild.py"))
    R, require, digest, place = [X[k] for k in ("R", "require", "digest", "place")]
    T, U = inner["T"], inner["U"]
    require(digest(image) == R["A"]["TARGET"], "node #115 target")
    doc, rows, inputs, _ = R["load"](root, objects, prior)
    links = prior["PREV"]["relative_relocations"](image)
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    blocked = set(IDS)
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
    parents = incoming(blocked)
    routes, entry = {}, {}
    for v in sorted(IDS):
        caller, = parents[v]
        u = caller["start"]
        tree, queue = {327: (0x26d7e10, 0x24bf670), 369: (0x26de820, 0x24bac90)}[sizes[v]]
        _, _, raw, fields = inputs[queue]
        siblings = {}
        for p, t in inspect(u)[0]:
            if sizes[t] != len(raw):
                continue
            b = body(t)
            slots = [t+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, n in fields]
            if place(t, raw, fields, slots) == b:
                siblings[t] = slots
        (t, slots), = siblings.items()
        q, = {q for (p, k, a, n), q in zip(fields, slots) if "4drop17h" in n and
              (p-1, q) in inspect(t)[0]}
        require(sizes[q] == 139, "queue destructor")
        signature = inner["signature"](q, body)
        require(signature and signature[0] == 0, "cleanup layout")
        local = sorted(x for x, n in sizes.items() if n == 139 and x >> 20 == v >> 20
                       and inner["signature"](x, body) == signature)
        routes[v] = dict(caller=u, sibling=t, sibling_symbol=rows[queue]["symbol"], fields=fields,
                         bindings=slots, sibling_sha256=digest(body(t)), primary=q, equivalent=local)
        entry[v] = tree
    desired = {inputs[t][3][0][3] for t in entry.values()}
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
        name = inputs[entry[v]][3][0][3]
        options = sorted(t for t in layouts[name] if 0 < v-t < 0x1000000)
        obj, i = definitions[name]
        cleanup_fields = [p for p, k, a, n in pool[name]["fields"] if "4drop17h" in n]
        require(len(cleanup_fields) == 7, "recursive destructor calls")
        first = routes[v]["primary"]
        callee, = [t for t in options if all((p-1, first) in inspect(t)[0] for p in cleanup_fields)]
        item = matches[v] = dict(selected=name, callee=callee, options={name: options})
        order = inner["locations"](inner["payloads"](obj, i, resolver),
                                   next(iter(literals[v >> 20, "anon.unit.4"])))
        slots, drops = [], set()
        for (_, k, a, f), (p, _, _, label) in zip(sorted(obj.fields[i]), pool[name]["fields"]):
            if k == 2:
                q = order[int(label.split(".")[-1])]
            elif k == 4 and "4drop17h" in label:
                q, = [t for pos, t in inspect(callee)[0] if pos == p-1]
                require(sizes[q] == 139, "disjoint recursive cleanup")
                drops.add(q)
            elif label in common:
                q = common[label]
            elif label in fixed:
                q = fixed[label]
            else:
                q, = T["options"](resolver, obj, k, f)
                require(common.setdefault(label, q) == q, "unique sysroot binding")
            slots.append(q)
        code = place(callee, obj.section(i), pool[name]["fields"], slots)
        require(code == body(callee) and drops == {first}, f"recursive binding {v:x}")
        item.update(helper_sha256=digest(code), helper_bindings=slots)
    peers139 = incoming({t for d in routes.values() for t in d["equivalent"]})
    for route in routes.values():
        choices = route["equivalent"]
        if choices:
            second, = [t for t in choices if len({x["start"] for x in peers139[t]}) >= 3]
        else:
            second = route["primary"]
        route.update(secondary=second, sha256=digest(body(route["primary"])),
                     secondary_sha256=digest(body(second)))

    plans = {}
    for v, item in matches.items():
        owner = entry[v]
        obj, sym, raw, fields = inputs[owner]
        slots, j = [], 0
        for idx, (p, k, a, name) in enumerate(fields):
            if k == 2:
                q = data_slot(v, obj, sym, idx, name)
            elif name == item["selected"]:
                q = item["callee"]
            elif "4drop17h" in name:
                q = routes[v][("primary", "secondary")[j]]
                j += 1
            else:
                q = common[name]
            slots.append(q)
        require(j == (2 if v in routes else 0), "drop references")
        plans[v] = place(v, raw, fields, slots), slots, owner

    archive, sources, records = bytearray(), bytearray(), []
    for v, (linked, slots, owner) in sorted(plans.items()):
        obj, sym, raw, fields = inputs[owner]
        native = prior["read_va"](image, v, sizes[v])
        require(linked == native and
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
        records.append(dict(id=IDS[v], start=v, length=len(raw), end=v+len(raw), source_symbol=rows[owner]["symbol"],
                            dependency="rust-alloc", source_sha256=digest(raw),
                            source_offset=len(archive), offset=len(archive), sha256=digest(linked),
                            fields=fields, bindings=slots, before_raw_equal_bytes=sum(a == b for a,b in zip(raw,native)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            alternates=alternates, unwind=unwind))
        archive.extend(linked)
        sources.extend(raw)
    report = dict(target_sha256=R["A"]["TARGET"], target="node115", source_sha256=digest(sources),
                  parent_sha256=doc, linked_sha256=digest(archive), bytes=len(archive),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  peers=peers, cleanup_peers=peers139, routes=routes, definitions=pool, helpers=matches,
                  callers=parents, shared=common, sysroot_sha256=digest(earlier))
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
