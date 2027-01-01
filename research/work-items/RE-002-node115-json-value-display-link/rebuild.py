"""Link serde_json Value serialization and Display in x86-64 Linux node #115."""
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


def generate(base, directory, image):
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

    def unit(name, key):
        path, = directory.glob("w7_serde_json_rmp_exact-*."+name+"-*-cgu."+key+".rcgu.o.rcgu.o")
        return prior["NAME"]["Object"](path.read_bytes())

    units = {key: unit("serde_json", key) for key in ("00", "02", "05", "10")}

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

    def section(name):
        start, = struct.unpack_from("<Q", image, 40)
        stride, count, strings = struct.unpack_from("<HHH", image, 58)
        secs = [struct.unpack_from("<IIQQQQIIQQ", image, start+i*stride) for i in range(count)]
        names = image[secs[strings][4]:secs[strings][4]+secs[strings][5]]
        s, = [s for s in secs if names[s[0]:].split(b"\0", 1)[0] == name]
        return s[3], image[s[4]:s[4]+s[5]]

    ro, data = section(b".rodata")
    got, got_data = section(b".got")

    def slot(q):
        x, = [p for p, dest in links.items() if dest == q and got <= p < got+len(got_data)]
        return x

    def literal(payload):
        p = data.find(payload)
        require(p >= 0 and data.find(payload, p+1) == -1, "unique literal")
        return ro+p

    display, error, numbers, ser = units.values()
    predecessors = {aligned(v): v for v in frames}

    def before(q, n):
        v = predecessors[q]
        require(frames[v]["end"] == v+n, "preceding extent")
        return v

    def field(obj, j, ref):
        names = {symbol(obj, s) for p, k, a, s in obj.rels(j) if k == 2 and s[2] == ref}
        n, = names
        return single(2, n)

    end = witness(display, 27)
    fmt = before(end, 3111)
    drop = witness(display, 16, lambda xs: before(before(fmt, 529), 206))
    io = witness(error, 17)
    panic = witness(unit("core", "0"), 92)
    visitor = witness(numbers, 7)
    compact_number = before(visitor, 1126)
    pretty_number = before(compact_number, 1126)
    pretty_map, compact_map = witness(ser, 12), witness(ser, 17)
    compact_escape = witness(ser, 21, lambda xs: single(4, sym(ser, 21)))
    pretty_escape = witness(ser, 25, lambda xs: single(4, sym(ser, 25)))
    compact = single(4, sym(ser, 31))
    pretty = single(4, sym(ser, 35))
    compact_seq = before(pretty_map, 1129)
    pretty_seq = before(compact_seq, 2324)
    chain = [pretty_map, compact_map, compact_escape, pretty_escape, pretty, compact]
    require(all(aligned(a) == b for a, b in zip(chain, chain[1:])), "serializer order")
    require([fmt, pretty_seq, compact_seq, pretty, compact] == sorted(seeds), "independent starts")

    # Number::serialize has the same unlinked code in both specializations.
    # Confirm disjoint partial intervals and retain both assignment orders.
    partial = []
    for j, addr in ((19, pretty_number), (23, compact_number)):
        source = numbers.symbol_bytes(method(numbers, j))
        require(len(source) == 1203 and "number..Number" in sym(numbers, j), "Number code")
        for p, q, n in ((172, 124, 35), (242, 194, 40), (349, 557, 57), (533, 741, 100)):
            require(source[p:p+n] == at(addr+q, n), "Number code interval")
            partial.append(dict(start=addr, section=j, source_offset=p, target_offset=q, length=n,
                                sha256=digest(source[p:p+n]), credited=False))
    require(numbers.symbol_bytes(method(numbers, 19)) == numbers.symbol_bytes(method(numbers, 23)),
            "identical Number inputs")
    local = {(display, 16): drop, (display, 27): end, (ser, 3): pretty_seq, (ser, 8): compact_seq,
             (ser, 21): compact_escape, (ser, 25): pretty_escape, (ser, 31): compact, (ser, 35): pretty}
    external = {sym(ser, i): q for i, q in ((3, pretty_seq), (8, compact_seq), (12, pretty_map),
                                             (17, compact_map), (21, compact_escape), (25, pretty_escape))}
    external.update({sym(numbers, 19): pretty_number, sym(numbers, 23): compact_number,
                     sym(display, 16): drop})
    # Build the complete dispatch tables and test each compiler addend
    # against the destination method, including every interior table.
    tables = {}

    def dispatch(obj, j, source, addr, pos):
        buf = bytearray(obj.section(j))
        require(buf == bytes(len(buf)) and len(obj.rels(j))*4 == len(buf), "dispatch size")
        offsets = sorted({a+4 for p, k, a, ref in obj.rels(source) if k == 2 and ref[2] == j})
        require(offsets and offsets[0] == 0, "dispatch bases")
        for i, (p, k, a, r) in enumerate(obj.rels(j)):
            base = max(x for x in offsets if x <= p)
            require((i*4, 2, source) == (p, k, r[2]) and 0 <= a-p+base < method(obj, source)[4],
                    "dispatch relocation")
            struct.pack_into("<i", buf, p, addr+a-pos-p)
        require(at(pos, len(buf)) == buf, "complete table " + str(j))
        tables[obj, j] = dict(address=pos, length=len(buf), entries=len(buf)//4, offsets=offsets, bytes=buf.hex())

    end_tab = field(display, 27, 29)
    dispatch(display, 24, 22, fmt, end_tab-len(display.section(24)))
    dispatch(display, 29, 27, end, end_tab)
    map_tab = field(ser, 12, 14)
    pos = map_tab-len(ser.section(10))-len(ser.section(5))
    for j, src, addr in ((5, 3, pretty_seq), (10, 8, compact_seq), (14, 12, pretty_map),
                         (19, 17, compact_map), (23, 21, compact_escape), (27, 25, pretty_escape),
                         (37, 35, pretty), (33, 31, compact)):
        if src in (12, 17, 21, 25):
            require(pos == field(ser, src, j), "map serializer tables")
        dispatch(ser, j, src, addr, pos)
        pos += len(ser.section(j))

    strings = {}

    def literals(obj, indices, position):
        for j in indices:
            blob = obj.section(j)
            require(obj.secs[j]["flags"] == 2 and blob == at(position, len(blob)), "literal pool")
            strings[obj, j] = position
            position += len(blob)

    literals(display, [31, 32, 33, 35, 36, 37], end_tab+len(display.section(29)))
    begin = field(ser, 21, 44)-1
    literals(ser, [43, 44, 45, 47, 48, 49, 50, 51, 54, 59, 60, 63], begin)
    require(field(display, 27, 37) == strings[display, 37] and
            field(ser, 12, 63) == strings[ser, 63], "shared literals")
    require(display.section(34) == ser.section(46) == b"truenull" and
            display.secs[34]["flags"] == ser.secs[46]["flags"] == 18, "mergeable booleans")

    def aligned_literals(sample):
        p = -1
        while (p := data.find(sample, p+1)) >= 0:
            if not (ro+p) % 4:
                yield ro+p

    negative, = aligned_literals(b"-inf")
    pooled = {}
    for offset, sample in ((0, b"true"), (4, b"null")):
        hits = sorted(aligned_literals(sample), key=lambda x: abs(x-negative))
        require(len(hits) >= 2 and abs(hits[0]-negative) < abs(hits[1]-negative), "pool distance")
        pooled[offset] = hits

    locations = {}
    source_path = field(display, 27, 39)
    path = links[source_path]
    for obj, j, ptr in [(display, 39, source_path), (display, 42, source_path+24)]+[
            (ser, j, field(ser, 12, 64)-24*(4-i)) for i, j in enumerate((52, 55, 57, 61, 64))]:
        (p, k, a, r), = obj.rels(j)
        b = obj.section(r[2])[r[3]+a:].split(b"\0", 1)[0]
        n, l, c = struct.unpack_from("<QII", obj.section(j), 8)
        m, line, col = struct.unpack("<QII", at(ptr+8, 16))
        require((p, k) == (0, 1) and len(b) == n and links[ptr] == path and (l, c) == (line, col)
                and b.endswith(b"/src/ser.rs") and at(path, m).endswith(b"/z_vendor/serde_json/src/ser.rs"),
                "source Location")
        locations[obj, j] = dict(address=ptr, path=path, source_length=n, length=m, line=l, column=c)

    def resolve(v, t, field, ref):
        p, k, a, n = field
        key = t, ref[2]
        if k == 4 and key in local:
            return local[key], "compiler-local reference and serializer order"
        if k == 4 and n in external:
            return external[n], "named cross-unit reference and serializer order"
        if k == 2 and key in tables:
            return tables[key]["address"], "complete dispatch table"
        if k == 2 and key in strings:
            return strings[key], "consecutive non-mergeable literals"
        if k == 2 and key in ((display, 34), (ser, 46)):
            return pooled[ref[3]][0], "nearest aligned merged literal"
        if k == 2 and key in locations:
            return locations[key]["address"], "ordered serializer Locations"
        return single(k, n), "disjoint compiler reference"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    choices = defaultdict(set)
    choices[2].update(pooled[0]+pooled[4])
    choices[9].update([slot(io), slot(panic)])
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
    require([len(aliases[v]) for v in sorted(seeds)] == [1, 1, 1, 1, 1], "source alias counts")
    records = []
    linked, sources = bytearray(), bytearray()
    for v, (t, s, original, fields, slots, code) in sorted(methods.items()):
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
    def by_unit(data):
        return {u+"."+str(j): val for (obj, j), val in data.items() for u, t in units.items() if t is obj}

    proof = dict(compiler_candidates=aliases, manifest_sha256=MANIFEST, parent_lock_sha256=BASE_LOCK,
                 dispatch=by_unit(tables), locations=by_unit(locations), strings=by_unit(strings),
                 literal_candidates=pooled, negative=negative, external=external, local=by_unit(local),
                 partial_number_witnesses=partial, number_assignment="compiler order, aliases unresolved")
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=LOCK,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


def main():
    require(digest((PROJECT / "Cargo.lock").read_bytes()) == BASE_LOCK, "Wave 7 serde_json probe")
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
        probe(Path(tmp))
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
