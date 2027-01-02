"""Link serde_json ordered map serialization and cleanup in x86-64 Linux node #115."""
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


def mapping(v, raw, fields, slots):
    # The map serializer also relaxes MOV into r15. The shared
    # linker handles its ADD and the visitor's r13 and r14 forms.
    instr = [(p, a, q) for (p, k, a, n), q in zip(fields, slots, strict=True) if k == 22 and p == 20]
    if not instr:
        return link(v, raw, fields, slots)
    (p, a, q), = instr
    require(raw[p-3:p+4] == bytes.fromhex("4c8b3d00000000") and a == -4, "compiler TLS instruction")
    require(fields[0][0] == p, "leading TLS access")
    result = bytearray(link(v, raw, fields[1:], slots[1:]))
    result[p-3:p+4] = bytes.fromhex("49c7c7")+struct.pack("<i", q)
    return bytes(result)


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
        path, = sorted(directory.glob("w7_serde_json_rmp_exact-*."+name+"-*-cgu."+key+".rcgu.o.rcgu.o"))
        return prior["NAME"]["Object"](path.read_bytes())

    units = {key: unit("serde_json", key) for key in ("01", "02", "03", "05", "06", "07", "08", "09")}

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

    parser, error, raw, visitor, common, indexmap, ser, brown = units.values()
    preds = {aligned(v): v for v in frames}

    def before(q, n):
        v = preds[q]
        require(frames[v]["end"] == v+n, "preceding extent")
        return v

    def after(q, n):
        v = aligned(q)
        require(frames[v]["end"] == v+n, "following extent")
        return v

    # Compiler order between two independent disjoint witnesses.
    witness(parser, 43)
    prev = witness(error, 49)
    wrapper = witness(ser, 5, lambda xs: after(after(prev, 487), 60))
    buckets = witness(ser, 7, lambda xs: after(wrapper, 203))
    optional = after(buckets, 545)
    map_drop = after(optional, 315)
    make_map = after(map_drop, 342)
    finish = after(make_map, 176)
    constructor = witness(raw, 9)
    write_str = witness(raw, 5, lambda xs: before(constructor, 108))
    write_char = witness(raw, 3, lambda xs: before(write_str, 270))
    require(aligned(finish) == write_char, "ordered map block")
    write_fmt = after(after(constructor, 25), 19)
    drop_string = witness(raw, 22, lambda xs: after(write_fmt, 21))
    fmt = witness(unit("core", "0"), 64)
    expect = witness(unit("core", "0"), 71)
    unit_std = unit("std", "0")
    random = witness(unit_std, 541)
    visit = witness(visitor, 7)
    storage = single(4, sym(common, 7))
    token = single(4, sym(visitor, 32))
    require(len(sites[4, sym(common, 7)]) == 3, "two slow visitor calls and wrapper")
    num = witness(indexmap, 18)
    require(before(num, 366) == token, "token before hash")
    free = after(after(after(num, 286), 162), 156)
    rehash = witness(brown, 10)
    require(aligned(free) == rehash, "table drop before rehash")
    capacity = witness(brown, 13, lambda xs: after(rehash, 325))
    require([optional, map_drop, make_map, finish, write_fmt, storage, token, free] == sorted(seeds),
            "independent ordered FDEs")
    tls, = {n for p, k, a, n in relocations(ser, method(ser, 5)) if k == 22}
    disp = single(22, tls)
    require(len(sites[22, tls]) == 5, "five disjoint RandomState instructions")
    filesz, memsz, align = O["P"]["geometry"](image)
    require(filesz < memsz+disp <= memsz-24 and disp % 8 == 0, "PT_TLS allocation")
    source_drop = method(visitor, 10)
    peer_drop = method(ser, 7)
    require(visitor.symbol_bytes(source_drop) == ser.symbol_bytes(peer_drop)
            and relocations(visitor, source_drop) == relocations(ser, peer_drop), "equivalent bucket Vec")
    # read.rs, the empty control block and the fmt::Write vtable form
    # one sequence after the serializer's diagnostic Location.
    records = {}
    for pos, dst in links.items():
        if not 0 < dst < ro+len(data) or dst < ro or pos < got-0x100000 or pos >= got:
            continue
        if not data[dst-ro:dst-ro+100].split(b"\0", 1)[0].startswith(b"/"):
            continue
        n, l, c = struct.unpack("<QII", at(pos+8, 16))
        if n < 140 and (l, c) == (690, 30) and at(dst, n).endswith(b"/z_vendor/serde_json/src/value/ser.rs"):
            records[pos] = (dst, n, l, c)
    (location, (path, count, line, col)), = records.items()
    (p, k, a, r), = ser.rels(51)
    b = ser.section(r[2])[r[3]+a:].split(b"\0", 1)[0]
    require((p, k) == (0, 1) and b.endswith(b"/src/value/ser.rs")
            and struct.unpack_from("<QII", ser.section(51), 8) == (len(b), line, col), "serializer Location")
    message = literal(ser.section(50))
    empty = location+24
    (p, k, a, r), = ser.rels(53)
    require((p, k) == (0, 1) and ser.section(53) == at(empty, 32) == bytes(32)
            and ser.section(r[2])[r[3]+a:r[3]+a+16] == at(links[empty], 16) == b"\xff"*16, "empty table")
    vtable = empty+32+24
    require(at(vtable, 48) == raw.section(39), "fmt::Write vtable")
    functions = [drop_string, write_str, write_char, write_fmt]
    require([links[vtable+p] for p in (0, 24, 32, 40)] == functions, "fmt::Write pointers")
    require([(p, k, a, r[2]) for p, k, a, r in raw.rels(39)] ==
            [(0, 1, 0, 22), (24, 1, 0, 5), (32, 1, 0, 3), (40, 1, 0, 20)], "Write compiler layout")
    paired = single(2, next(symbol(visitor, r) for p, k, a, r in visitor.rels(7) if r[2] == 43))
    token_loc = paired-24
    original_read = struct.unpack_from("<QII", visitor.section(39), 8)
    observed = struct.unpack("<QII", at(token_loc+8, 16))
    require(links[token_loc] == links[empty+32] and at(token_loc, 24) == at(empty+32, 24)
            and at(links[token_loc], observed[0]).endswith(b"/z_vendor/serde_json/src/read.rs")
            and original_read[1:] == (597, 9) and observed[1:] == (570, 9), "read.rs Location gap")
    constants = {}
    for p, k, a, r in visitor.rels(32):
        if r[2] == 31:
            chunk = visitor.section(31)[r[3]:r[3]+16]
            require(len(chunk) == 16, "token constant")
            i = -1
            positions = []
            while (i := data.find(chunk, i+1)) >= 0:
                if (ro+i) % 16 == 0:
                    positions.append(ro+i)
            constants[r[3]] = positions
    a, b = sorted(constants)
    pairs = sorted((abs(x-y), x, y) for x in constants[a] for y in constants[b])
    require(pairs and (len(pairs) == 1 or pairs[0][0] < pairs[1][0]), "unique closest token pair")
    constants = {a: pairs[0][1], b: pairs[0][2]}
    nineteen = single(2, next(symbol(visitor, r) for p, k, a, r in visitor.rels(7)
                               if k == 2 and symbol(visitor, r) == next(
                                   symbol(brown, z) for _, op, _, z in brown.rels(7) if z[2] == 24)))
    reference = nineteen-48
    table_loc = reference-24
    n, l, c = struct.unpack("<QII", at(table_loc+8, 16))
    require(links[table_loc] == links[reference] == links[nineteen]
            and at(links[table_loc], n).endswith(b"/hashbrown-0.15.2/src/raw/mod.rs")
            and brown.section(18)[16:] == struct.pack("<II", l, c), "hashbrown Location")
    require(links[nineteen-24] == links[nineteen] and brown.section(22)[16:] == at(nineteen-8, 8),
            "adjacent hashbrown Location")

    def resolve(v, t, field, ref):
        p, k, a, n = field
        key = t, ref[2]
        if k == 4 and key in ((ser, 7), (visitor, 10)):
            return buckets, "equivalent preceding bucket Vec"
        if k == 4 and n == sym(brown, 13):
            return capacity, "capacity after rehash"
        if k == 4 and n == sym(brown, 7):
            return free, "table drop before rehash"
        if k == 4 and n == sym(unit_std, 541):
            return random, "unique getrandom body"
        if k == 9 and "expect_failed" in n:
            return slot(expect), "unique expect_failed slot"
        if k == 9 and "fmt5write" in n:
            return slot(fmt), "unique fmt::write slot"
        if k == 2:
            if key == (visitor, 31):
                return constants[ref[3]], "closest aligned token pair"
            bindings = {(ser, 50): message, (ser, 51): location, (ser, 53): empty, (raw, 39): vtable,
                        (visitor, 39): token_loc, (brown, 18): table_loc, (brown, 22): nineteen-24}
            if key in bindings:
                return bindings[key], "checked data sequence"
        return single(k, n), "disjoint compiler reference"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    choices = defaultdict(set)
    choices[22].update([disp-8, disp+8])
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
        methods[v] = t, s, original, fields, slots, mapping(v, original, fields, slots)
        for name, o in sorted(units.items()):
            for candidate in o.syms:
                if candidate[1] == 2 and candidate[2] and candidate[4] == len(original) and o.symbol_bytes(candidate) == original:
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           same_fields=relocations(o, candidate) == fields))
    require([len(aliases[v]) for v in sorted(seeds)] == [1, 1, 1, 1, 1, 1, 1, 1], "source alias counts")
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
            controls.append(wrong(mapping(v, original, fields, changed)))
            alts = sorted(choices[k]-{slots[i]})
            failures = []
            for q in alts:
                changed[i] = q
                failures.append(wrong(mapping(v, original, fields, changed)))
            groups.append(dict(kind=k, name=n, address=slots[i],
                               sites=[(t, j) for t, j, x in sites[k, n] if x == slots[i]]))
            refs.append(dict(method=kinds[v, p], index=len(groups)-1, alternatives=alts,
                             wrong_alias_mismatches=failures))
        for i in range(len(original)):
            changed = bytearray(original)
            changed[i] ^= 1
            try:
                trial = mapping(v, changed, fields, slots)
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
                 controls=dict(storage=storage, visitor=visit, offset=disp, filesz=filesz, memsz=memsz, align=align),
                 location=location, message=message, empty=empty, vtable=vtable, functions=functions,
                 token_location=token_loc, token_constants=constants, token_pairs=pairs, source_read=original_read,
                 target_read=observed, hashbrown=table_loc, hashbrown_neighbor=reference, buckets=buckets)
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
