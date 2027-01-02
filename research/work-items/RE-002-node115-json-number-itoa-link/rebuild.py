"""Link serde_json Number serialization and the unsigned itoa writer in x86-64 Linux node #115."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import os
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
O = runpy.run_path(str(HERE.parent / "RE-002-node115-json-ordered-value-link/rebuild.py"))
TARGET, digest, require, symbol, relocations, check_registry, link = [O[k] for k in
    ("TARGET", "digest", "require", "symbol", "relocations", "check_registry", "link")]
PROJECT, BASE_LOCK, MANIFEST = (O[key] for key in ("PROJECT", "BASE_LOCK", "MANIFEST"))
LOCK = "1241ce1ab41d8e095df8498f8afb6a7b2aa704e3a5fce84470e6bb4e2cdd0e6b"


def probe(out):
    path = O["probe"](out)
    lock = path.parent / "Cargo.lock"
    src = lock.read_bytes()
    require(src.count(b'version = "1.0.19"') == 1, "one itoa lock")
    data = src.replace(b'version = "1.0.19"', b'version = "1.0.11"').replace(
        b"3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4",
        b"49f1f14873335454500d59611f1cf4a4b0f786f9ac11f4312a78e4cf2566695b")
    require(digest(data) == LOCK, "ordered probe with itoa 1.0.11")
    lock.write_bytes(data)
    return path


def build(base, out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", "x86_64-unknown-linux-gnu", "--manifest-path", probe(out),
                    "--target-dir", out], env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "x86_64-unknown-linux-gnu/release/deps"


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

    units = {key: unit("serde_json", key) for key in ("00", "02", "04", "08", "10")}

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

    display, error, maps, numbers, ser = units.values()
    predecessors = {aligned(v): v for v in frames}

    def before(q, n):
        v = predecessors[q]
        require(frames[v]["end"] == v+n, "preceding extent")
        return v

    # Start from the disjoint visitor. No prior signed or unsigned itoa
    # placement is needed to derive the FDEs, tables or Location.
    visitor = witness(maps, 18)
    compact = before(visitor, 1126)
    pretty = before(compact, 1126)
    reserve = witness(numbers, 22, lambda xs: before(pretty, 142))
    grow = single(4, sym(numbers, 12))
    require(grow == before(reserve, 233), "reserve calls finish_grow")
    second = before(grow, 100)
    first = before(second, 100)
    writer = before(first, 322)
    signed = before(writer, 366)
    require([writer, pretty, compact] == sorted(seeds), "aligned numeric FDEs")

    decimal = numbers.section(39)
    require(decimal == b"".join(b"%02d" % x for x in range(100)), "decimal digits")

    def dispatch(addr, i, j, location):
        b = bytearray(numbers.section(j))
        require(b == bytes(64) and len(numbers.rels(j)) == 16, "dispatch length")
        for n, (p, k, a, r) in enumerate(numbers.rels(j)):
            require((p, k, r[2]) == (n*4, 2, i) and 0 <= a-p%16 < 1126, "relative dispatch")
            struct.pack_into("<i", b, p, addr+a-p-location)
        return bytes(b)

    tables, candidates = [], []
    p = -1
    while (p := data.find(decimal, p+1)) >= 0:
        candidates.append(ro+p)
        if p >= 128:
            combined = dispatch(pretty, 24, 26, ro+p-128)+dispatch(compact, 28, 30, ro+p-64)
            if data[p-128:p] == combined:
                tables.append((ro+p, combined))
    (digits, jumps), = tables
    require(len(candidates) > 1 and at(digits-128, 328) == jumps+decimal, "unique dispatch and digits")
    token = witness(maps, 53, lambda xs: single(4, sym(maps, 53)))
    read = single(2, next(symbol(maps, r) for p, k, a, r in maps.rels(53) if r[2] == 61))
    location = read-24
    (p, k, a, r), = numbers.rels(41)
    src = numbers.section(r[2])[r[3]+a:].split(b"\0", 1)[0]
    n, l, c = struct.unpack_from("<QII", numbers.section(41), 8)
    m, line, col = struct.unpack("<QII", at(location+8, 16))
    require((p, k, n) == (0, 1, len(src)) and (l, c) == (line, col) == (224, 1)
            and src.endswith(b"/src/lib.rs") and at(links[location], m).endswith(b"/z_vendor/itoa/src/lib.rs"),
            "itoa Location preceding token Location")
    length, ln, column = struct.unpack("<QII", at(read+8, 16))
    require((ln, column) == (570, 9) and
            at(links[read], length).endswith(b"/z_vendor/serde_json/src/read.rs"), "token Location")

    # Independently compare three callers of Number. Keep both compiler
    # aliases even though the call edges identify their separate addresses.
    fmt = witness(display, 22)
    long = witness(ser, 31)
    short = witness(ser, 36)
    require(single(4, sym(numbers, 24)) == pretty and single(4, sym(numbers, 28)) == compact,
            "numeric call graph")
    require(len(sites[4, sym(numbers, 24)]) == len(sites[4, sym(numbers, 28)]) == 2, "two calls each")
    unexpected = witness(error, 49)
    witness(numbers, 4, lambda xs: signed)
    for j, addr in ((39, digits), (41, location)):
        name, = {symbol(numbers, r) for p, k, a, r in numbers.rels(4) if r[2] == j}
        require(single(2, name) == addr, "signed writer data cross-check")
    null = single(2, next(symbol(display, r) for p, k, a, r in display.rels(22) if r[2] == 34 and r[3] == 4))
    require(numbers.section(38) == at(null, 4) == b"null", "shared null")

    def resolve(v, t, field, ref):
        p, k, a, n = field
        if k == 4 and ref[2] in (4, 6):
            return (signed if ref[2] == 4 else writer), "adjacent signed and unsigned writers"
        if k == 2 and ref[2] in (26, 30):
            return (digits-128 if ref[2] == 26 else digits-64), "unique combined dispatch and digits"
        if k == 2 and ref[2] == 39:
            return digits, "unique combined dispatch and digits"
        if k == 2 and ref[2] == 41:
            return location, "ordered source Locations"
        if k == 2 and ref[2] == 38:
            return null, "Display null literal"
        return single(k, n), "disjoint compiler reference"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    choices = defaultdict(set)
    choices[2].update(candidates)
    choices[4].update((pretty, compact))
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
    require([len(aliases[v]) for v in sorted(seeds)] == [1, 2, 2], "source alias counts")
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
    proof = dict(compiler_candidates=aliases, manifest_sha256=MANIFEST, parent_lock_sha256=O["LOCK"],
                 visitor=visitor, token=token, read=read, reserve=reserve, grow=grow, signed=signed,
                 decimal_candidates=candidates, digits=digits, dispatch=jumps.hex(), callers=[fmt, long, short],
                 null=null, source_length=len(src), length=m, line=line, column=col, location=location,
                 unexpected=unexpected)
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
