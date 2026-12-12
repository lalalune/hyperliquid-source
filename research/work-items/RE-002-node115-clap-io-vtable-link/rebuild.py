"""Verify both short Vec writer methods from the complete clap vtable."""
import argparse
import json
import mmap
from pathlib import Path
import runpy
import tempfile
import struct


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-002-node115-clap-alloc-roles-link"
L = runpy.run_path(str(SOURCE / "rebuild.py"))
TARGET, RANGE, digest, require, symbol, relocations, apply = [L[k] for k in
    ("TARGET", "RANGE", "digest", "require", "symbol", "relocations", "apply")]


USAGE = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-usage-link/rebuild.py"))
build, unique, adjacent, PREFIX = [USAGE[k] for k in ("build", "unique", "adjacent", "PREFIX")]


def check_registry(path, records):
    # Reject every overlap except reintegration of this same body.
    ranges = [(r["start"], r["end"]) for r in records]
    require(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), "packet overlap")
    rows = json.loads(path.read_bytes())["windows"]
    for t in rows:
        if t["target"] != "node115" or t["end"] <= ranges[0][0] or t["start"] >= ranges[-1][1]:
            continue
        for r in records:
            if t["end"] <= r["start"] or t["start"] >= r["end"]:
                continue
            require((r["id"], r["start"], r["end"], r["sha256"]) ==
                    (t["id"], t["start"], t["end"], t["target_body_sha256"]),
                    "registry collision " + t["id"])


def source_inputs(definitions, frames, seeds):
    result = {}
    for v, r in seeds.items():
        src = r["source"]
        raw, = {o.symbol_bytes(s) for o, s in definitions[r["source_symbol"]]
                if s[2] == r["section"]}
        require(frames[v]["end"] == v+len(raw) == v+r["length"] and digest(raw) == src["body_sha256"],
                "compiler section and FDE")
        result[v] = raw
    return result


def sequence(frames, seeds, hits, body):
    (o, anchor), = hits[0x162c890]
    require(anchor[2] == 21 and "10is_new_arg" in anchor[0], "clap parser anchor")
    start, addresses, sections = 0x162c890, {}, []
    for i in (21, 19, 17, 16, 14, 13, 11, 9, 7, 5, 3):
        raw = o.section(i)
        if i != 21:
            start -= (len(raw)+15) & ~15
        f, = [s for obj, s in hits[start] if obj == o and s[2] == i]
        require(frames[start]["end"] == start+len(raw), "source extent")
        addresses[i] = start
        item = dict(section=i, start=start, length=len(raw), source_sha256=digest(raw), symbol=f[0])
        if start not in seeds:
            item["target_sha256"] = digest(body(start))
        sections.append(item)
    selected, starts, aliases = {}, {}, {}
    for v, r in seeds.items():
        i = r["section"]
        require(addresses[i] == v, "aligned compiler order")
        s, = [s for obj, s in hits[v] if obj == o and s[2] == i]
        require(s[0] == r["source_symbol"], "named section")
        selected[v] = o, s
        starts[v] = dict(method="FDE and compiler order", anchor=addresses[21], section=i)
        aliases[v] = sorted({f[0] for y, f in hits[v]})
    return o, addresses, selected, starts, aliases, sections


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1]
              if r["section"] == ".text" and 0x162c3b0 <= r["start"] < 0x1678000}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    definitions, _ = L["objects_by_name"](prior, directory)
    inputs = source_inputs(definitions, frames, seeds)

    def body(v):
        require(v not in seeds, "measured entry as witness")
        return prior["read_va"](image, v, frames[v]["end"]-v)
    positions, hits, refs, witnesses = L["local_index"](frames, definitions, inputs, body)
    links = prior["PREV"]["relative_relocations"](image)
    o, addr, selected, starts, aliases, trace = sequence(frames, seeds, hits, body)
    require({addr[13], addr[16]} == set(seeds), "two codegen roles")

    # Derive all eight pointer targets before consulting the vtable.
    # The local drop is bracketed by two other compiler sections.
    before, = [v for v, rows in hits.items() if any(y == o and f[2] == 118 for y, f in rows)]
    drop = (frames[before]["end"]+15) & ~15
    after = (frames[drop]["end"]+15) & ~15
    require(all(any(y == o and f[2] == i for y, f in hits[v])
                for v, i in ((drop, 120), (after, 122))), "drop placement")
    addr[120] = drop
    table = o.section(247)
    fields = o.rels(247)
    require(len(table) == 80 and int.from_bytes(table[8:16], "little") == 24 and
            int.from_bytes(table[16:24], "little") == 8, "Vec size and alignment")
    require([p for p, k, a, f in fields] == [0, 24, 32, 40, 48, 56, 64, 72], "all pointers")
    roles = {}
    for p, k, a, f in fields:
        n = symbol(o, f)
        require(k == 1 and a == 0 and table[p:p+8] == bytes(8), "R_X86_64_64")
        if f[2]:
            dest = addr[f[2]]
        else:
            dest, = positions[n]
            require(p == 72 and "9write_fmt" in n, "external default method")
        require(dest in positions[n], "complete method")
        roles[p] = dict(name=n, offset=p, target=dest, source_section=f[2],
                        candidates=sorted(positions[n]))
    require(roles[40]["name"] == seeds[addr[13]]["source_symbol"] and
            roles[48]["name"] == seeds[addr[16]]["source_symbol"], "named table roles")

    # Find the table by four other entries. Neither measured slot
    # participates in this anchor. Require a complete payload match.
    options = [t-24 for t, value in links.items() if value == addr[17] and
               all(links.get(t-24+p) == roles[p]["target"] for p in (32, 56, 64))]
    start, = options
    actual = bytearray(prior["read_va"](image, start, 80))
    require({p for p in range(0, 80, 8) if start+p in links} == set(roles), "table dynamic entries")
    require(actual == table, "unrelocated table")
    expected = bytearray(table)
    for p, row in roles.items():
        struct.pack_into("<Q", actual, p, links[start+p])
        struct.pack_into("<Q", expected, p, row["target"])
    require(actual == expected, "entire relocated vtable")
    exchanges = []
    for a in roles:
        for b in roles:
            if a >= b:
                continue
            wrong = expected.copy()
            wrong[a:a+8], wrong[b:b+8] = wrong[b:b+8], wrong[a:a+8]
            diff = sum(x != y for x, y in zip(actual, wrong))
            require(diff, "exchanged vtable entries")
            exchanges.append(dict(left=a, right=b, mismatches=diff))

    records, outputs = [], bytearray()
    for v, r in sorted(seeds.items()):
        obj, s = selected[v]
        source = obj.symbol_bytes(s)
        require(not relocations(obj, s) and len(source) == 3 and source == inputs[v], "raw method")
        target = prior["read_va"](image, v, 3)
        require(source == target and source != prior["read_va"](image, v+1, 3), "exact interval")
        other, = set(seeds)-{v}
        diff = sum(x != y for x, y in zip(target, inputs[other]))
        require(diff, "other method")
        p, = [p for p, row in roles.items() if row["target"] == v]
        starts[v].update(table=start, slot=start+p, offset=p)
        unwind = prior["profile"](image, frames[v], obj, s, links)
        records.append(dict(id=r["id"], start=v, length=3, end=v+3, source_symbol=s[0],
                            dependency=r["dependency"], source_sha256=digest(source),
                            sha256=digest(source), offset=len(outputs), source_offset=len(outputs),
                            fields=[], bindings=[], references=[], before_raw_equal_bytes=3,
                            wrong_per_reference=[], wrong_binding_mismatches=0, wrong_method_mismatches=diff,
                            start_evidence=starts[v], compatible_symbols=aliases[v],
                            section=s[2], source_candidates=len(hits[v]), unwind=unwind))
        require(r["source"]["offset"] == len(outputs), "source interval")
        outputs.extend(source)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(outputs),
                  linked_sha256=digest(outputs), bytes=len(outputs), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=len(outputs), records=records, reference_groups=[], witnesses={}, aliases={},
                  placement_evidence=dict(chain=trace, drop_neighbors=[before, drop, after],
                                          vtable=start, table_source_sha256=digest(table),
                                          table_linked_sha256=digest(expected), members=roles, exchanges=exchanges))
    return {"source-code.bin": outputs, "linked-code.bin": outputs,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    paths = parser.add_mutually_exclusive_group()
    paths.add_argument("--objects", type=Path)
    paths.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        directory = args.objects or build(base, (args.build_dir or Path(tmp)).resolve())
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), image)
    check_registry(args.registry or base.parent / "byte-windows.json",
                   json.loads(outputs["linked-comparison.json"])["records"])
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()
