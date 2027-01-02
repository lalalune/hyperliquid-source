"""Link serde_json two IndexMap insertion aliases in x86-64 Linux node #115."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import struct
import tempfile


HERE = Path(__file__).resolve().parent
O = runpy.run_path(str(HERE.parent / "RE-002-node115-json-ordered-value-link/rebuild.py"))
TARGET, digest, require, symbol, relocations, check_registry, link = [O[k] for k in
    ("TARGET", "digest", "require", "symbol", "relocations", "check_registry", "link")]
PROJECT, BASE_LOCK, LOCK, MANIFEST, probe, build = [O[k] for k in
    ("PROJECT", "BASE_LOCK", "LOCK", "MANIFEST", "probe", "build")]


G = runpy.run_path(str(HERE.parent / "RE-002-node115-json-map-growth-link/rebuild.py"))
ALT_LOCK, ALT_MANIFEST, alternate_project, alternate_build = [
    G[k] for k in ("ALT_LOCK", "ALT_MANIFEST", "alternate_project", "alternate_build")]


def generate(base, directory, image, alternate):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    links = prior["PREV"]["relative_relocations"](image)
    by_size = defaultdict(list)
    for v, fr in frames.items():
        if all(fr["end"] <= t or v >= t+r["length"] for t, r in seeds.items()):
            by_size[fr["end"]-v].append(v)

    def at(v, size):
        require(all(v+size <= t or v >= t+r["length"] for t, r in seeds.items()),
                "measured interval in placement")
        return prior["read_va"](image, v, size)

    def unit(name, key, folder=directory):
        path, = sorted(folder.glob("w7_serde_json_rmp_exact-*."+name+"-*-cgu."+key+".rcgu.o.rcgu.o"))
        return prior["NAME"]["Object"](path.read_bytes())

    units = {key: unit("serde_json", key) for key in ("05", "06", "11")}

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    def sym(t, i):
        return method(t, i)[0]

    def single(k, name):
        options = {q for _, _, q in sites[k, name]}
        require(len(options) == 1, "reference " + str(k) + " " + name + " " + str(sorted(options)))
        q, = options
        return q

    def aligned(v):
        return (frames[v]["end"]+15) & ~15

    evidence = []
    sites = defaultdict(list)

    def witness(t, i, select=None):
        f = method(t, i)
        raw = t.symbol_bytes(f)
        fields = relocations(t, f)
        choices = {}
        for v in by_size[len(raw)]:
            actual = at(v, len(raw))
            addrs = [(0 if k == 22 else v+p-a)+struct.unpack_from("<i", actual, p)[0] for p, k, a, name in fields]
            if link(v, raw, fields, addrs) == actual:
                choices[v] = addrs
        require(choices, "missing disjoint witness " + f[0])
        v = select(sorted(choices)) if select else next(iter(choices))
        require(v in choices and (select is not None or len(choices) == 1), "disjoint witness")
        slots = choices[v]
        evidence.append(dict(start=v, source_symbol=f[0], length=len(raw), candidates=sorted(choices),
                             source_sha256=digest(raw), fields=fields, bindings=slots, credited=False,
                             sha256=digest(at(v, len(raw)))))
        for (p, k, a, n), q in zip(fields, slots, strict=True):
            sites[k, n].append((v, p, q))
        return v

    visitor, vec, core = units.values()
    obj = unit("serde_json", "11", alternate)
    alt = {core: obj}
    visit = witness(visitor, 7)
    outside = witness(core, 11)
    require(outside == single(4, sym(core, 11)), "separate JSON specialization and visitor")
    uses = {}
    locations = {}
    roles = defaultdict(list)
    expected = {}
    for j in range(15, 36, 2):
        (p, k, a, r), = obj.rels(j)
        path = obj.section(r[2])[r[3]+a:].split(b"\0", 1)[0]
        n, l, c = struct.unpack_from("<QII", obj.section(j), 8)
        require((p, k, n) == (0, 1, len(path)), "Location fields")
        if path.endswith(b"/indexmap-2.10.0/src/map/core.rs"):
            suffix = b"/z_vendor/indexmap/src/map/core.rs"
        else:
            suffix = b"/z_vendor/hashbrown-0.15.2/src/raw/mod.rs"
            require(path.endswith(b"/hashbrown-0.15.2/src/raw/mod.rs"), "Location file")
        primary = struct.unpack_from("<QII", core.section(j), 8)
        require(primary[2] == c and (primary[1] == l or (primary[1], l) in ((347, 344), (530, 527))),
                "primary Location")
        expected[j] = (suffix, l, c)
        locations[j] = dict(file=suffix.decode(), primary=primary[1:], alternate=[l, c])
    path_addresses = {}
    for j, (suffix, l, c) in expected.items():
        name, = {symbol(core, r) for p, k, a, r in core.rels(11) if k == 2 and r[2] == j}
        entry = single(2, name)
        path = links[entry]
        n, line, col = struct.unpack("<QII", at(entry+8, 16))
        require((line, col) == (l, c) and at(path, n).endswith(suffix), "reference source Location")
        path_addresses[path] = (suffix, n)
    require(len(path_addresses) == 2, "two vendor paths")
    reverse = {}
    for adr, path in links.items():
        if path not in path_addresses:
            continue
        suffix, length = path_addresses[path]
        n, line, col = struct.unpack("<QII", at(adr+8, 16))
        if length != n:
            continue
        for j, key in expected.items():
            if key == (suffix, line, col):
                roles[j].append(adr)
                reverse[adr] = j
    require(set(roles) == set(expected), "all compiler Locations")
    for j, r in locations.items():
        r["candidates"] = sorted(roles[j])

    def nearest(v):
        def select(xs):
            ordered = sorted(xs, key=lambda x: abs(x-v))
            require(len(ordered) == 1 or abs(ordered[0]-v) < abs(ordered[1]-v), "unique nearest")
            return ordered[0]
        return select

    cs = O["L"]["cs"]
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True

    def anchor(v):
        # Select the nearest outside FDE containing a RIP-relative
        # LEA to any one of the eleven compiler Location roles.
        starts = (x for xs in by_size.values() for x in xs)
        for w in sorted(starts, key=lambda x: abs(x-v)):
            b = at(w, frames[w]["end"]-w)
            if b"\x8d" not in b:
                continue
            instructions = list(decoder.disasm(b, w))
            if not instructions or instructions[-1].address+instructions[-1].size != w+len(b):
                continue
            refs = []
            for ins in instructions:
                if ins.mnemonic != "lea" or ins.operands[1].mem.base != cs.x86.X86_REG_RIP:
                    continue
                dst = ins.address+ins.size+ins.disp
                if dst in reverse:
                    refs.append(dict(instruction=ins.address, encoding=ins.bytes.hex(), target=dst,
                                     section=reverse[dst]))
            if refs:
                candidates = {j: nearest(refs[0]["target"])(hits) for j, hits in roles.items()}
                require(all(candidates[r["section"]] == r["target"] for r in refs), "outside LEA group")
                return dict(start=w, length=len(b), sha256=digest(b), refs=refs,
                            bindings=candidates, credited=False)
        raise ValueError("missing Location user")

    choices = defaultdict(set)
    choices[2].update(reverse)
    for v in sorted(seeds):
        grow = witness(vec, 29, nearest(v))
        choices[4].update(evidence[-1]["candidates"])
        bucket = witness(core, 9, nearest(v))
        choices[4].update(evidence[-1]["candidates"])
        (p, k, a, n), = [f for f in relocations(core, method(core, 9)) if f[1] == 4]
        value, = {q for w, off, q in sites[k, n] if w == bucket and off == p}
        require(k == 4 and value in frames, "bucket tail-call target")
        uses[v] = dict(finish_grow=grow, bucket=bucket, value=value, anchor=anchor(v),
                       value_extent=frames[value]["end"]-value)

    def resolve(v, t, field, ref):
        p, k, a, n = field
        pair = uses[v]
        if k == 2:
            return pair["anchor"]["bindings"][ref[2]], "adjacent disjoint source Location group"
        if k == 4 and n == sym(vec, 29):
            return pair["finish_grow"], "nearest compatible finish_grow"
        if k == 4 and ref[2] in (6, 9):
            return pair["value" if ref[2] == 6 else "bucket"], "nearest bucket and disjoint tail call"
        return single(k, n), "disjoint compiler reference"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    for v, seed in seeds.items():
        t = units[seed["unit"]]
        s = method(t, seed["section"])
        original = t.symbol_bytes(s)
        require(seed["source_symbol"] == s[0] and digest(original) == seed["source"]["body_sha256"] and
                len(original) == seed["length"] == frames[v]["end"]-v, "source and FDE extent")
        fields = relocations(t, s)
        slots = []
        for field, (_, _, _, ref) in zip(fields, t.rels(s[2]), strict=True):
            q, kind = resolve(v, t, field, ref)
            p, k, a, n = field
            slots.append(q)
            choices[k].add(q)
            kinds[v, p] = kind
        methods[v] = t, s, original, fields, slots, link(v, original, fields, slots)
        for name, o in sorted(units.items()):
            for candidate in o.syms:
                if candidate[1] == 2 and candidate[2] and candidate[4] == len(original) and o.symbol_bytes(candidate) == original:
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           same_fields=relocations(o, candidate) == fields))
    require([len(aliases[v]) for v in sorted(seeds)] == [1, 1], "source alias counts")
    records = []
    linked, sources = bytearray(), bytearray()
    for v, (t, s, original, fields, slots, code) in sorted(methods.items()):
        obj = alt[t]
        f = method(obj, s[2])
        other_fields = relocations(obj, f)
        require([(p, k, a) for p, k, a, n in fields] == [(p, k, a) for p, k, a, n in other_fields]
                and obj.symbol_bytes(f) == original and link(v, obj.symbol_bytes(f), other_fields, slots) == code,
                "second IndexMap object and relocation geometry")
        target = prior["read_va"](image, v, len(code))
        require(code == target and prior["read_va"](image, v+1, len(code)) != code, "raw body "+hex(v))

        def wrong(data):
            diff = sum(a != b for a, b in zip(data, target))
            require(diff and len(data) == len(target), "negative control")
            return diff

        refs, controls = [], []
        for i, (p, k, a, n) in enumerate(fields):
            changed = slots.copy()
            changed[i] += 8
            controls.append(wrong(link(v, original, fields, changed)))
            alts = sorted(choices[k]-{slots[i]})
            failures = []
            for q in alts:
                changed[i] = q
                failures.append(wrong(link(v, original, fields, changed)))
            groups.append(dict(kind=k, name=n, address=slots[i],
                               sites=[(t, j) for t, j, x in sites[k, n] if x == slots[i]]))
            refs.append(dict(method=kinds[v, p], index=len(groups)-1, alternatives=alts,
                             wrong_alias_mismatches=failures))
        for i in range(len(original)):
            changed = bytearray(original)
            changed[i] ^= 1
            try:
                trial = link(v, changed, fields, slots)
            except ValueError as err:
                require(str(err) in ("compiler relocation", "compiler TLS instruction"), "nonzero source operand")
            else:
                require(wrong(trial) == 1, "source corruption")
        row = seeds[v]
        require(row["source"]["offset"] == len(sources), "source interval")
        records.append(dict(id=row["id"], start=v, length=len(code), end=v+len(code), source_symbol=s[0],
                            dependency=row["dependency"], source_sha256=digest(original), sha256=digest(code),
                            offset=len(linked), source_offset=len(sources), fields=fields, bindings=slots,
                            references=refs, before_raw_equal_bytes=sum(a == b for a, b in zip(original, target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            source_corruptions=len(original), section=s[2], source_candidates=len(aliases[v]),
                            unwind=prior["profile"](image, frames[v], t, s, links),
                            new=row["new"], start_evidence=dict(
                                method="ordered compiler bodies and complete FDE" if row["new"] else "registered FDE",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, manifest_sha256=MANIFEST, parent_lock_sha256=BASE_LOCK,
                 alternate_lock=ALT_LOCK, alternate_manifest=ALT_MANIFEST, locations=locations,
                 placements=uses, visitor=visit, outside=outside)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=LOCK,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


def main():
    require(digest((PROJECT / "Cargo.lock").read_bytes()) == BASE_LOCK, "Wave 7 serde_json probe")
    parser = argparse.ArgumentParser(description=__doc__)
    paths = parser.add_mutually_exclusive_group()
    paths.add_argument("--objects", type=Path)
    paths.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--alternate-objects", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        probe(Path(tmp))
        directory = args.objects or build(base, (args.build_dir or Path(tmp)).resolve())
        alternate_project(Path(tmp) / "probe210")
        alternate = args.alternate_objects or alternate_build((args.build_dir or Path(tmp)).resolve() / "v210")
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), image, alternate.resolve())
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
