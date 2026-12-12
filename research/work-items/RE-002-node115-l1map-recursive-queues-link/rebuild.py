"""Place recursive bodies using cleanups in separately called queue helpers."""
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
    "btree-once-w12": (0x1c66760, 0x34e7ea0, 0x4c7b8e0),
    "coll-w12": (0x1cb8750, 0x4c37f80),
    "w4-thinlto-rust-alloc": (0x1cb6e30, 0x4c588b0),
}
IDS = {v: f"node115-{tag}-{v:x}" for tag, members in COHORT.items() for v in members}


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
    blocked = set(IDS)
    sizes, body, inspect, _ = X["index"](image, frames, blocked)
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
    selected = defaultdict(list)
    for r in entries:
        tree, = [f for f in r["fields"] if f["role"] == "12insert_entry"]
        queue, = [f for f in r["fields"] if f["role"] == "10insert_mut"]
        v, w = tree["destination"], queue["destination"]
        peer = peers[v]
        t = peer["bindings"][0]
        if t not in IDS:
            continue
        owner = r["start"]
        name = peer["fields"][0][3]
        require("16insert_recursing17h" in name and
                (peer["fields"][0][0]-1, t) in inspect(v)[0], "recursive edge")
        require(digest(body(owner)) == r["sha256"] and all(
            (f["offset"]-1, f["destination"]) in inspect(owner)[0] for f in (tree, queue)),
            "two distinct dispatcher edges")
        _, _, raw, fields = inputs[w]
        sibling = body(w)
        bindings = [w+p-a+struct.unpack_from("<i", sibling, p)[0] for p, k, a, n in fields]
        require(place(w, raw, fields, bindings) == sibling and digest(sibling) == rows[w]["target_sha256"],
                "queue witness")
        cleanups = {}
        for (p, k, a, n), q in zip(fields, bindings):
            if k != 4 or "4drop17h" not in n:
                continue
            require(sizes[q] == 139 and (p-1, q) in inspect(w)[0], "queue destructor")
            require(cleanups.setdefault(n, q) == q, "single queue destructor")
        selected[t].append(dict(dispatch=owner, dispatch_sha256=digest(body(owner)),
                                entry=v, name=name, queue=w, queue_sha256=digest(sibling),
                                queue_symbol=rows[w]["symbol"], fields=fields, bindings=bindings,
                                cleanups=cleanups))
    require(selected.keys() == IDS.keys(), "recursive witnesses")
    definitions = {}
    desired = {r["name"] for witnesses in selected.values() for r in witnesses}
    for path in sorted(objects.glob("probe.probe.*.rcgu.o")):
        data = path.read_bytes()
        obj = U["Object"](data)
        for label, i in obj.functions.items():
            name = T["canonical"](label)
            if name not in desired:
                continue
            require(name not in definitions, "duplicate specialization")
            owner = prior["NAME"]["Object"](data)
            native, = [s for s in owner.syms if s[1] == 2 and s[2] == i and
                       s[4] == len(obj.section(i)) and T["canonical"](s[0]) == name]
            require(owner.symbol_bytes(native) == obj.section(i), "compiler body")
            definitions[name] = obj, i, owner, native
    require(definitions.keys() == desired, "compiler recursive definitions")

    plans, sources, outputs, records = {}, bytearray(), bytearray(), []
    for t, sites in sorted(selected.items()):
        name, = {s["name"] for s in sites}
        obj, i, owner, native = definitions[name]
        raw = obj.section(i)
        require(sizes[t] == len(raw), "recursive FDE extent")
        locations = {next(iter(literals[s["entry"] >> 20, "anon.unit.4"])) for s in sites}
        anchor, = locations
        order = inner["locations"](inner["payloads"](obj, i, resolver), anchor)
        fields, bindings = [], []
        for p, k, a, f in sorted(obj.fields[i]):
            label = inner["label"](obj, f)
            if k == 2:
                q = order[int(label.split(".")[-1])]
            elif k == 4 and "4drop17h" in label:
                q, = {s["cleanups"][label] for s in sites}
            elif label in common:
                q = common[label]
            elif label in fixed:
                q = fixed[label]
            else:
                q, = T["options"](resolver, obj, k, f)
                require(common.setdefault(label, q) == q, "unique sysroot binding")
            fields.append((p, k, a, label))
            bindings.append(q)
        linked = place(t, raw, fields, bindings)
        plans[t] = raw, linked, fields, bindings, name, owner, native

    for t, (raw, linked, fields, slots, name, owner, native) in plans.items():
        target = prior["read_va"](image, t, sizes[t])
        require(linked == target and prior["read_va"](image, t+1, len(raw)) != linked,
                f"full recursive body {t:x}")
        controls = []
        for j in range(len(slots)):
            test = slots.copy()
            test[j] += 8
            wrong = place(t, raw, fields, test)
            controls.append(sum(a != b for a, b in zip(wrong, target)))
        require(all(controls), "field perturbations")
        unwind = prior["profile"](image, frames[t], owner, native, links)
        records.append(dict(id=IDS[t], start=t, length=len(raw), end=t+len(raw), source_symbol=name,
                            dependency="rust-alloc", fields=fields, bindings=slots, sha256=digest(linked),
                            offset=len(outputs), source_offset=len(sources), source_sha256=digest(raw),
                            before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            unwind=unwind))
        outputs.extend(linked)
        sources.extend(raw)
    report = dict(target_sha256=R["A"]["TARGET"], target="node115", source_sha256=digest(sources),
                  parent_sha256=doc, linked_sha256=digest(outputs), bytes=len(outputs),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  peers=peers, callers=selected, shared=common, sysroot_sha256=digest(earlier))
    return {"source-code.bin": sources, "linked-code.bin": outputs,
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
