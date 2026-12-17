"""Link queue aliases by reused and new growth slots and disjoint wrap users."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import struct
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
PAIRS = "RE-001-node115-l1map-pairs"
COHORT = {0x24bb030, 0x4547210, 0x454b7c0, 0x454dc60, 0x454dd60, 0x57eaf00, 0x57ec1b0, 0x57edcb0}
BRACKETS = ((0x24baef0, 0x24bb130), (0x454b6a0, 0x454bdf0),
            (0x454db50, 0x454de60), (0x57ebf70, 0x57ec940))
WITNESSES = {0x24: 0x24b9e30, 0x45: 0x454cf00, 0x57: 0x57eddb0}


def generate(root, objects, prior, image):
    base = root.parent
    X = runpy.run_path(str(base / "RE-002-node115-l1map-queue-cleanups-link" / "rebuild.py"))
    R, require, digest, place = [X[k] for k in ("R", "require", "digest", "place")]
    require(digest(image) == R["A"]["TARGET"], "node #115 target")
    doc, rows, inputs, entries = R["load"](root, objects, prior)
    links = prior["PREV"]["relative_relocations"](image)
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    queues = {v for v, r in rows.items() if "10insert_mut" in r["symbol"]}
    require(len(queues) == 67 and COHORT <= queues, "parent queues")
    view = X["index"](image, frames, COHORT)
    sizes, body, inspect, incoming = view
    fixed = json.loads((R["G"]["HERE"] / "linked-comparison.json").read_bytes())["fixed_bindings"]
    templates, copies = X["wrap_copies"](COHORT, inputs, view, fixed)
    roots = {}
    for r in entries:
        queue, = [f for f in r["fields"] if f["role"] == "10insert_mut"]
        t, v = r["start"], queue["destination"]
        if v not in queues:
            continue
        require(digest(body(t)) == r["sha256"] and (queue["offset"]-1, v) in inspect(t)[0],
                "dispatch queue edge")
        roots[v] = dict(entry=t, length=sizes[t], shape=r["source_sha256"], sha256=r["sha256"])
    sibling_users = {r["start"] for c in copies.values() for r in c["outside_references"]
                     if r["length"] == 254}
    users = incoming({r["entry"] for r in roots.values()} | sibling_users | COHORT)

    def callers(v):
        return {site["start"] for site in users[roots[v]["entry"]]}

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    sites = {}

    def slot(t):
        b = body(t)
        ins = list(md.disasm(b, t))
        require(ins[-1].address+ins[-1].size == t+sizes[t], "bracket disassembly")
        i, = [x for x in ins if x.address < t+82 and x.mnemonic == "call" and x.bytes[:2] == b"\xff\x15"]
        q = i.address + i.size + i.disp
        require(links[q] in frames, "growth entry")
        sites[t] = dict(length=len(b), sha256=digest(b), instruction=i.address-t, slot=q, target=links[q])
        return q

    predicted, alias_of = {}, {}
    shape_groups = defaultdict(list)
    for v in sorted(COHORT):
        shape_groups[roots[v]["length"]].append(v)
    require({k: len(vs) for k, vs in shape_groups.items()} == {252: 2, 255: 4, 268: 1, 236: 1},
            "dispatch profiles")
    for start, end in BRACKETS:
        left, right = slot(start), slot(end)
        require(right == left+16, "one new growth slot")
        inside = [v for v in COHORT if start < v < end]
        if len(inside) == 1:
            v, = inside
            predicted[v] = left+8
        else:
            # One singleton dispatcher and one multiply used dispatcher.
            require(len(inside) == 2 and len({roots[v]["shape"] for v in inside}) == 1,
                    "paired dispatchers")
            fresh, = [v for v in inside if len(callers(v)) == 1]
            reused, = [v for v in inside if len(callers(v)) > 1]
            predicted[fresh] = left+8
    original, alias = shape_groups[252]
    require(roots[original]["shape"] == roots[alias]["shape"], "252-byte pair")
    predicted[alias] = predicted[original]
    alias_of[alias] = original

    # The early insert_mut has matching 254-byte source, two identical wrap
    # branches, a 545-byte caller and a paired 295-byte tree helper.
    early = 0x24ba080
    _, _, raw, fields = inputs[reused]
    binding = [early+p-a+struct.unpack_from("<i", body(early), p)[0] for p, k, a, n in fields]
    user, = users[early]
    require(place(early, raw, fields, binding) == body(early) and binding[1] == binding[2] and
            binding[0] == slot(early) and user["length"] == 545 and
            any(sizes[q] == 295 for _, q in inspect(user["start"])[0]), "early reused growth")
    multiple = [v for v in shape_groups[255] if len(callers(v)) > 1]
    require(len(multiple) == 2 and reused in multiple, "two multiply used aliases")
    for v in multiple:
        predicted[v] = binding[0]
        alias_of[v] = early

    # The remaining role has a second 555-byte dispatcher immediately
    # following the 10,761-byte inlined user.
    deferred, = COHORT - predicted.keys()
    second, = [r for r in users[deferred] if r["length"] == 555]
    source = 0x3bf6950
    require(sizes[source] == 10761 and 0 <= second["start"]-source-sizes[source] < 16 and
            any(sizes[q] == 295 for _, q in inspect(second["start"])[0]) and
            any(sizes[q] == 2966 for _, q in inspect(source)[0]), "adjacent inline user")
    calls = [x for x in md.disasm(body(source), source) if x.bytes[:2] == b"\xff\x15"]
    i, = [x for x in calls if sizes.get(links.get(x.address+x.size+x.disp)) == 152]
    q = i.address+i.size+i.disp
    predicted[deferred] = q
    alias_of[deferred] = source
    sites[source] = dict(length=sizes[source], sha256=digest(body(source)), instruction=i.address-source,
                         slot=q, target=links[q])

    definitions = {}
    for path in sorted(objects.glob("probe.owner.*.rcgu.o")):
        obj = prior["NAME"]["Object"](path.read_bytes())
        for sym in obj.syms:
            if sym[1] == 2 and sym[2] and "4grow17h" in sym[0]:
                definitions[sym[0].split(".llvm.")[0]] = obj, sym
    anchors = {}
    _, _, sibling, fs = inputs[0x24bb490]
    for region, v in WITNESSES.items():
        b = body(v)
        bindings = [v+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, name in fs]
        require(place(v, sibling, fs, bindings) == b and links[bindings[-1]] in frames, "panic witness")
        anchors[region] = dict(start=v, sha256=digest(b), data=bindings[3:])
    require(len({r["data"][-1] for r in anchors.values()}) == 1, "shared panic slot")

    def external(t):
        return {f["start"] for f in copies[t]["outside_references"]}

    choices = {}
    for v in sorted(COHORT):
        n = roots[v]["length"]
        options = templates[v]
        if n == 252:
            matches = [t for t in options if not external(t)]
            mode = "unused by any disjoint caller"
        elif n == 268:
            user, = [u["start"] for u in users[v] if u["length"] == 359]
            matches = [t for t in options if any(
                sizes[q] == 254 and any(u["length"] == 1308 and 0 < u["start"]-user < 4096
                                        for u in users[q]) for q in external(t))]
            mode = "nearby specialized dispatchers"
        elif n == 236:
            matches = [t for t in options if any(
                sizes[q] == 443 and any(sizes[z] == 644 for _, z in inspect(q)[0])
                for q in external(t))]
            mode = "shared 644-byte tree operation"
        else:
            require(n == 255, "dispatch size")
            matches = [t for t in options if any(
                q in roots and roots[q]["shape"] == roots[v]["shape"] for q in external(t))]
            mode = "same parent dispatch shape"
        selected, = matches
        choices[v] = dict(method=mode, candidates=options, eligible=matches, selected=selected)
    require(choices[deferred]["selected"] in {q for _, q in inspect(source)[0]},
            "wrap and growth have the same inline user")

    plans = {}
    for v in sorted(COHORT):
        obj, sym, raw, fields = inputs[v]
        require(len(fields) == 6 and [k for p, k, a, n in fields] == [9, 4, 4, 2, 2, 9],
                "six queue references")
        q, w = predicted[v], choices[v]["selected"]
        o, s = definitions[fields[0][3]]
        grow = bytearray(body(links[q]))
        for p, k, a, _ in o.rels(s[2]):
            require(k == 9 and a == -4, "growth fields")
            grow[p:p+4] = bytes(4)
        require(grow == o.symbol_bytes(s), "growth layout")
        text, location, panic = anchors[v >> 20]["data"]
        payload = [obj.section(ref[2]) for _, _, _, ref in obj.rels(sym[2])[3:5]]
        path, = obj.rels(obj.rels(sym[2])[4][3][2])
        filename = obj.section(path[3][2])
        require(prior["read_va"](image, text, len(payload[0])) == payload[0] and
                prior["read_va"](image, location+8, 16) == payload[1][8:] and
                prior["read_va"](image, links[location], len(filename)) == filename, "bounds data")
        slots = [q, w, w, text, location, panic]
        plans[v] = place(v, raw, fields, slots), slots
    archive, sources, records = bytearray(), bytearray(), []
    for v, (linked, slots) in sorted(plans.items()):
        r = rows[v]
        obj, sym, raw, fields = inputs[v]
        native = prior["read_va"](image, v, sizes[v])
        require(linked == native and digest(linked) == r["target_sha256"] and
                prior["read_va"](image, v+1, len(raw)) != linked, f"queue comparison {v:x}")
        controls, alternatives = [], []
        for i in range(len(slots)):
            alt = slots.copy()
            alt[i] += 8
            controls.append(sum(a != b for a, b in zip(native, place(v, raw, fields, alt))))
        for t in templates[v]:
            if t == slots[1]:
                continue
            alt = slots.copy()
            alt[1:3] = [t, t]
            diff = sum(a != b for a, b in zip(native, place(v, raw, fields, alt)))
            alternatives.append(dict(wrap=t, differences=diff))
        require(all(controls) and all(x["differences"] for x in alternatives), "negative controls")
        unwind = prior["profile"](image, frames[v], obj, sym, links)
        records.append(dict(id=f"node115-w20-sysroot-mono-{v:x}", start=v, length=len(raw),
                            end=v+len(raw), source_symbol=r["symbol"], dependency="rust-alloc",
                            source_sha256=digest(raw), source_offset=len(archive), offset=len(archive),
                            sha256=digest(linked), fields=fields, bindings=slots,
                            before_raw_equal_bytes=sum(a == b for a, b in zip(raw, native)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            alternatives=alternatives, unwind=unwind))
        archive.extend(linked)
        sources.extend(raw)
    report = dict(target_sha256=R["A"]["TARGET"], target="node115", source_sha256=digest(sources),
                  parent_sha256=doc, linked_sha256=digest(archive), bytes=len(archive),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  sites=sites, aliases=alias_of, anchors=anchors, roots=roots, users=users,
                  copies=copies, choices=choices, brackets=BRACKETS)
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
