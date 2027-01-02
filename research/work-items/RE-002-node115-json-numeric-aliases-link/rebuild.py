"""Link serde_json numeric parser aliases in Linux x86-64 node #115."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import struct
import tempfile


HERE = Path(__file__).resolve().parent
L = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-alloc-roles-link/rebuild.py"))
TARGET, digest, require, symbol, relocations = [L[k] for k in
    ("TARGET", "digest", "require", "symbol", "relocations")]
P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-randomstate-tls-link/rebuild.py"))
check_registry, link = (P[k] for k in ("check_registry", "link"))
CENSUS = "RE-002-node115-rmp-serde-json-monomorph-census"
READER = HERE.parent / "RE-002-node115-json-map-reader-link"
LOCK = "c3127e9e5bace065eef5e04dd5b74b3dee20e1a192c950c3845ac2f215628680"
build = runpy.run_path(str(READER / "rebuild.py"))["build"]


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

    def unit(root, pattern):
        path, = sorted(root.glob(pattern))
        return prior["NAME"]["Object"](path.read_bytes())

    library = unit(directory, "hl_node115_rmp_json_bin-*.hl_node115_rmp_json_lib-*-cgu.02.rcgu.o.rcgu.o")
    units = {"lib": library}

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    evidence = []
    sites = defaultdict(list)


    census = base / CENSUS
    snapshot = (census / "census.json").read_bytes()
    bodies = (census / "bodies.bin").read_bytes()
    saved = dict(census_sha256=digest(snapshot), bodies_sha256=digest(bodies))
    require(saved["census_sha256"] == "07022372d7230b3b163819fb3386bcd938472b14fb7915394865b8b848f5a987" and
            saved["bodies_sha256"] == "b3a97a0f77a8103d15e5209fb5cf58b43e99dd4f6e7b1493bf7c5cdc12d3fd67",
            "Wave 13 inputs")
    old = {row["id"]: row for row in json.loads(snapshot)["windows"]}

    def packet(name, report, report_sha, code_sha):
        path = base / ("RE-002-node115-" + name)
        metadata = (path / report).read_bytes()
        code = (path / "bodies.bin").read_bytes()
        require(digest(metadata) == report_sha and digest(code) == code_sha, "prior evidence " + name)
        saved[name] = [report_sha, code_sha]
        return {r["start"]: r for r in json.loads(metadata)["records"]}, code

    w2 = packet("zforks-wave2-byte-matches", "records.json",
                "b3f643823291f485f50fada6b8d3040aa80759934ef1a6b4316b8c290d7f3795",
                "20a6f0573c55034edf1852520f65e2d48d6efd59b377861e699575da3a92bac6")
    w3 = packet("zforks-wave3-byte-matches", "records.json",
                "1636da857dcf05ff78f791a97e363b3c663f939d91310440d70b77a3a9efaea6",
                "3ebd0d9095d56529d7eddadf38029a54098c26e16466f09032d1a17c5594dc88")
    sv = packet("thinlto-std-vendor-census", "census.json",
                "422963cb59ad7cf883aaa834cf1ba20e9ee13719cc46ad61abbf4e92c8bd05c5",
                "85aeee11cc9588a5fc032b1957de1b2c9dd851722cbb7318a50bf91ede521b74")

    def compiler_input(pair, v):
        rows, src = pair
        r = rows[v]
        i = r["source_offset"]
        blob = src[i:i+r["end"]-v]
        require(digest(blob) == r["source_body_sha256"] and r["start"] == v, "prior slice")
        fields = [(f["offset"], f["kind"], f["addend"], r["symbol"]) for f in r["relocations"]]
        return r["symbol"], blob, fields

    require(len(seeds) == 17 and sum(r["id"] in old for r in seeds.values()) == 15, "prior IDs")
    for v, seed in seeds.items():
        s = method(library, seed["section"])
        if seed["id"] in old:
            row = old[seed["id"]]
            i = row["source_body_offset"]
            require(row["start"] == v and row["end"] == v+s[4], "Wave 13 interval")
            blob = bodies[i:i+s[4]]
            original = [(x["offset"], x["type"], x["addend"]) for x in row["relocations"]]
        else:
            _, blob, fields = compiler_input(w2, v)
            original = [x[:3] for x in fields]
        require(blob == library.symbol_bytes(s) and
                original == [(p, k, a) for p, k, a, n in relocations(library, s)], "prior compiler evidence")

    def witness(v, package):
        if isinstance(package, int):
            s = method(library, package)
            source = library.symbol_bytes(s)
            fields, name = relocations(library, s), s[0]
        else:
            name, source, fields = compiler_input(package, v)
        require(v in by_size[len(source)], "witness extent")
        raw = at(v, len(source))
        slots = [v+p-a+struct.unpack_from("<i", raw, p)[0] for p, k, a, n in fields]
        require(link(v, source, fields, slots) == raw, "complete external witness")
        evidence.append(dict(start=v, source_symbol=name, length=len(source), source_sha256=digest(source),
                             geometry=[f[:3] for f in fields], bindings=slots, credited=False, sha256=digest(raw)))
        return {f[0]: q for f, q in zip(fields, slots, strict=True)}

    # Reconstruct these uncredited neighbors using the current objects
    # alone. Their linked comparisons are not used as placement inputs.
    exp0 = witness(0x5c515f0, 1096)
    dec0 = witness(0x5c52460, 1173)
    over0 = witness(0x5c525c0, 1181)
    require(exp0[510] == exp0[551] == dec0[321] == over0[139] and dec0[86] == 0x5c515f0,
            "external numeric group")
    add, mul = exp0[631], exp0[618]
    require(add == exp0[644] and links[exp0[595]] == 0x5c525c0, "primary arithmetic slots")
    long = witness(0x2f1abd0, sv)
    sub = long[936]
    require(long[910] == long[923] == long[949] == long[962] == long[975] == add,
            "second arithmetic group")
    columns = zip((286, 294, 334, 401, 460), (108, 116, 156, 205, 264), (198, 206, 246, 305, 413))
    shared = []
    for i, j, k in columns:
        require(exp0[i] == dec0[j] == long[k], "shared constants and POW10")
        shared.append(exp0[i])
    require(long[706] == shared[0] and long[714] == shared[1] and long[758] == shared[2], "long constants")
    for p, n in ((286, 16), (294, 16), (334, 8), (460, 16), (95, 8)):
        obj_index, fields = (1096, exp0) if p != 95 else (1181, over0)
        (q, k, a, r), = [f for f in library.rels(obj_index) if f[0] == p]
        i = r[3]+a+4
        require(k == 2 and at(fields[q], n) == library.section(r[2])[i:i+n], "constant content")
    require(at(links[shared[3]], 2472) == b"".join(struct.pack("<d", float("1e"+str(i))) for i in range(309)),
            "POW10 contents")

    def location(index, address):
        (offset, kind, a, r), = library.rels(index)
        path = library.section(r[2])[r[3]+a:].split(b"\0", 1)[0]
        n, line, col = struct.unpack_from("<QII", library.section(index), 8)
        length, l, c = struct.unpack("<QII", at(address+8, 16))
        require((offset, kind, n, line, col) == (0, 1, len(path), l, c), "source location")
        stem = b"/src/read.rs" if index == 3086 else b"/src/de.rs"
        require(path.endswith(b"/serde_json-1.0.152"+stem) and
                at(links[address], length).endswith(b"/z_vendor/serde_json"+stem), "source path")

    location(3086, exp0[638])
    location(2976, exp0[612])
    sites_read = sorted(q for q, x in links.items() if x == links[exp0[638]]
                        and at(q+8, 16) == at(exp0[638]+8, 16))
    require(len(sites_read) == 45, "reader aliases")
    readers = []
    for address, package in ((0x1575d40, w3), (0x1700040, w3), (0x1d761f0, w2),
                             (0x1d76380, w2), (0x3ef2440, w2), (0x4779d90, w3), (0x5259a00, w2)):
        values = witness(address, package)
        require("13parse_integer" in evidence[-1]["source_symbol"], "integer witness")
        if len(values) == 7:
            peek, got, number, repeated, error, loc, panic = values.values()
            require(number == repeated, "converging direct jumps")
        else:
            peek, got, number, error, loc, panic = values.values()
        require(seeds[number]["length"] == 834 and panic == add and
                peek in by_size[102] and error in by_size[71], "parser call roles")
        for j, delta in [(2968, -48), (2970, -24), (2974, 0), (2976, 24)]:
            location(j, loc+delta)
        read = min(t for t in sites_read if t > loc+24)
        require(read-loc <= 16384, "reader Location beyond group")
        location(3086, read)
        dec, over = got-8, got+8
        if links[got] == 0x5c51b90:
            require(links[dec] == 0x5c52460 and over == exp0[595], "primary GOT group")
        else:
            require(links[got] == 0x2f1abd0 and dec == long[892] and seeds[links[over]]["length"] == 167,
                    "second GOT group")
        readers.append(dict(number=number, parse_integer=address, peek=peek, error=error, loc=loc,
                            read=read, long_slot=got, decimal_slot=dec, exponent_slot=over))

    # Match duplicates by independent peek_error order. Each normal group
    # has one exponent in the following 4 KiB. The group with two readers
    # has two exponents and the lower peek_error goes to the first one.
    placement = {}
    for loc in sorted({r["loc"] for r in readers}):
        group = sorted([r for r in readers if r["loc"] == loc], key=lambda r: r["peek"])
        last = max(r["parse_integer"] for r in group)
        exponents = sorted(v for v, row in seeds.items() if row["length"] == 648 and last < v < last+4096)
        require(len(exponents) == len(group), "exponent cohort")
        for row, v in zip(group, exponents, strict=True):
            row["exponent"] = v
            placement[row["number"]] = placement[v] = row

    second, = [r for r in readers if links[r["long_slot"]] == 0x2f1abd0]
    exp, dec, over = long[685], links[second["decimal_slot"]], links[second["exponent_slot"]]
    require((seeds[exp]["length"], seeds[dec]["length"], seeds[over]["length"]) == (648, 339, 167)
            and long[380] in by_size[71] and long[943] == long[904]+24, "secondary overflow group")
    location(2976, long[904]-24)
    location(3086, long[943])
    placement[exp] = placement[dec] = placement[over] = dict(exponent=exp, error=long[380], loc=long[904]-48,
                                                            read=long[943], exponent_slot=second["exponent_slot"])
    require(placement.keys() == seeds.keys(), "complete placement")

    def resolve(v, obj, field, r):
        p, k, a, n = field
        row = placement[v]
        if k == 2 and n.startswith(".LCPI"):
            section = seeds[v]["section"]
            if section == 1181:
                return over0[95], "scalar negative zero"
            i = int(n.split("_")[-1])
            return shared[(0, 1, 2, 4)[i]], "compiler constants and external uses"
        if k == 2:
            loc = row["loc"]
            return {2968: loc-48, 2970: loc-24, 2976: loc+24, 3086: row["read"]}[r[2]], "Location order"
        if k == 4:
            if "14parse_exponent" in n:
                return row["exponent"], "parser cohort"
            if "10peek_error" in n:
                return row["peek"], "paired integer lookahead"
            require("5error" in n, "error role")
            return row["error"], "external error call"
        require(k == 9, "GOT relocation")
        if "parse_exponent_overflow" in n:
            return row["exponent_slot"], "overflow GOT after parse_long_integer"
        if "parse_decimal_overflow" in n:
            return row["decimal_slot"], "overflow GOT before parse_long_integer"
        if "POW10" in n:
            return shared[3], "external POW10 GOT"
        q, = [q for op, q in (("add", add), ("mul", mul), ("sub", sub)) if "panic_const_"+op+"_overflow" in n]
        return q, "shared arithmetic panic"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = defaultdict(set)
    choices[2].update(sites_read)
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
    require([len(aliases[v]) for v in sorted(seeds)] == [2 if seeds[v]["length"] == 648 else 1 for v in sorted(seeds)], "source alias counts")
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
                                method="Wave 13 and zforks Wave 2 number sites",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=saved, placements=placement, arithmetic=[mul, add, sub], constants=shared, read_locations=sites_read)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=LOCK,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses=evidence, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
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
    require(digest((READER / "Cargo.lock").read_bytes()) == LOCK, "reader lock")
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
