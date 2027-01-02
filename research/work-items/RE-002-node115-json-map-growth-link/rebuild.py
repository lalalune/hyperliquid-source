"""Link serde_json hashbrown reserve and IndexMap insertion in x86-64 Linux node #115."""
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
PROJECT, BASE_LOCK, LOCK, MANIFEST, probe, build = [O[k] for k in
    ("PROJECT", "BASE_LOCK", "LOCK", "MANIFEST", "probe", "build")]


ALT_LOCK = "20280005b36456953b21cb1e3bdc2981d7d77353c0465272576dc21c2b57a2b4"
ALT_MANIFEST = "225d7be3b06f0dcd25b075542e7316d756c5e7c49a01d459b5272f8ab3cd279f"


def alternate_project(out):
    manifest = probe(out)
    lock = manifest.parent / "Cargo.lock"
    text = manifest.read_bytes().replace(b'"=2.7.1"', b'"=2.10.0"')
    data = lock.read_bytes().replace(b'version = "2.7.1"', b'version = "2.10.0"').replace(
        b"8c9c992b02b5b4c94ea26e32fe5bccb7aa7d9f390ab5c1221ff895bc7ea8b652",
        b"fe4cd85333e22411419a0bcae1297d25e58c9443848b11dc6a86fefe8c78a661")
    require(digest(text) == ALT_MANIFEST and digest(data) == ALT_LOCK, "only IndexMap version changed")
    manifest.write_bytes(text)
    lock.write_bytes(data)
    return manifest


def alternate_build(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", "x86_64-unknown-linux-gnu", "--manifest-path", alternate_project(out),
                    "--target-dir", out], env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "x86_64-unknown-linux-gnu/release/deps"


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

    units = {key: unit("serde_json", key) for key in ("01", "05", "06", "07", "09", "10", "11")}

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

    parser, visitor, vec, indexmap, table, ser, core = units.values()
    alt = {units[k]: unit("serde_json", k, alternate) for k in ("09", "10", "11")}
    preds = {aligned(v): v for v in frames}

    def before(q, n):
        v = preds[q]
        require(frames[v]["end"] == v+n, "preceding extent")
        return v

    # Bucket growth is called in the visitor. The disjoint serializer
    # entry and two Vec growth methods locate the two code groups.
    visit = witness(visitor, 7)
    insert = single(4, sym(core, 11))
    require(len(sites[4, sym(core, 11)]) == 2, "two insertions")
    bucket = witness(core, 9, lambda xs: before(insert, 40))
    value_drop = witness(core, 6, lambda xs: before(bucket, 529))
    require({q for v, p, q in sites[4, sym(core, 6)] if v == bucket} == {value_drop}, "bucket drop")
    hash_key = witness(indexmap, 18)
    guard1 = witness(table, 3, lambda xs: aligned(hash_key))
    guard2 = witness(table, 5, lambda xs: aligned(guard1))
    drop = witness(table, 7, lambda xs: aligned(guard2))
    rehash = aligned(drop)
    capacity = witness(table, 13, lambda xs: aligned(rehash))
    require([rehash, insert] == sorted(seeds), "independent starts")
    deserializer = witness(parser, 43)
    other = witness(vec, 25, lambda xs: links[single(9, sym(vec, 25))])
    grow = witness(vec, 27, lambda xs: before(other, 100))
    finish = witness(vec, 29, lambda xs: aligned(other))
    require(single(4, sym(vec, 29)) == finish, "both grow_one calls")
    pretty = witness(ser, 12)
    runtime = unit("core", "0")
    bounds = witness(runtime, 81)
    add = witness(runtime, 113)
    multiply = witness(runtime, 115, lambda xs: aligned(add))
    require("panic_const_mul_overflow" in sym(runtime, 115), "mul panic role")
    shared = {sym(vec, 27): slot(grow), sym(table, 10): slot(rehash),
              sym(runtime, 81): slot(bounds), sym(runtime, 115): slot(multiply)}
    # Resolve dynamic libc references through authentic ELF64 GLOB_DAT
    # entries. PLT slots for the same names are distinct.
    dynsym = section(b".dynsym")[1]
    dynstr = section(b".dynstr")[1]
    imports = {}
    for loc, info, ad in struct.iter_unpack("<QQq", section(b".rela.dyn")[1]):
        if (info & 0xffffffff) != 6:
            continue
        idx, = struct.unpack_from("<I", dynsym, (info >> 32)*24)
        n = dynstr[idx:].split(b"\0", 1)[0]
        if n in (b"memmove", b"memset", b"bcmp"):
            require(got <= loc < got+len(got_data) and ad == 0 and n.decode() not in imports,
                    "unique imported slot")
            imports[n.decode()] = loc
    require(len(imports) == 3 and imports["memset"] == single(9, "memset"), "libc imports")

    def field(obj, j, ref):
        n, = {symbol(obj, r) for p, k, a, r in obj.rels(j) if k == 2 and r[2] == ref}
        return single(2, n)

    first = field(table, 13, 45)-14*24
    last = field(ser, 12, 64)+24
    require(last == first+23*24, "18 hashbrown/indexmap plus five JSON Locations")
    locations = {}
    for obj, numbers, base in [(table, [16, 18, 20, 22, 24, 26, 28, 30, 32, 34, 36, 38, 40, 42,
                                         45, 47, 49, 51], first),
                               (ser, [52, 55, 57, 61, 64], first+18*24),
                               (core, range(15, 36, 2), last)]:
        for t, j in enumerate(numbers):
            addr = base+t*24
            (p, k, a, r), = obj.rels(j)
            path = obj.section(r[2])[r[3]+a:].split(b"\0", 1)[0]
            n, line, col = struct.unpack_from("<QII", obj.section(j), 8)
            m, ln, c = struct.unpack("<QII", at(addr+8, 16))
            filename = at(links[addr], m)
            require((p, k, n, c) == (0, 1, len(path), col), "Location descriptor")
            if path.endswith(b"/src/map/core.rs"):
                require(filename.endswith(b"/z_vendor/indexmap/src/map/core.rs"), "IndexMap path")
                require((line, ln) in ((51, 51), (59, 59), (347, 344), (530, 527)), "IndexMap lines")
            elif path.endswith(b"/src/raw/mod.rs"):
                require(path.endswith(b"/hashbrown-0.15.2/src/raw/mod.rs") and line == ln and
                        filename.endswith(b"/z_vendor/hashbrown-0.15.2/src/raw/mod.rs"), "hashbrown lines")
            else:
                require(line == ln and path.endswith(b"/src/ser.rs")
                        and filename.endswith(b"/z_vendor/serde_json/src/ser.rs"), "serde_json lines")
            other_obj = alt[obj]
            (p, k, a, r), = other_obj.rels(j)
            alternate_path = other_obj.section(r[2])[r[3]+a:].split(b"\0", 1)[0]
            an, al, ac = struct.unpack_from("<QII", other_obj.section(j), 8)
            require((p, k, an, al, ac) == (0, 1, len(alternate_path), ln, c), "alternate Location")
            if path.endswith(b"/src/map/core.rs"):
                require(alternate_path.endswith(b"/indexmap-2.10.0/src/map/core.rs"), "IndexMap 2.10.0")
            locations[obj, j] = dict(address=addr, path=links[addr], source=[n, line, col],
                                     alternate=[al, ac], target=[m, ln, c])
    message = field(table, 13, 44)
    require(at(message, len(table.section(44))) == table.section(44), "capacity diagnostic")
    control = table.section(9)[:16]
    require(control == b"\x80"*16, "SIMD control group")
    control_addr, = (ro+p for p in range((-ro) % 16, len(data)-15, 16) if data[p:p+16] == control)

    def resolve(v, t, field, ref):
        p, k, a, n = field
        if k == 2:
            if t is table and ref[2] == 9:
                require(ref[3] == 0, "SIMD group")
                return control_addr, "unique aligned control group"
            if t is table and ref[2] == 44:
                return message, "with_capacity_in diagnostic"
            return locations[t, ref[2]]["address"], "ordered source Locations"
        if k == 4 and ref[2]:
            return {(core, 9): bucket, (core, 6): value_drop, (table, 3): guard1,
                    (table, 5): guard2}[t, ref[2]], "adjacent cleanup"
        if k == 9 and n in shared:
            return shared[n], "unique dynamic slot and ordered FDE"
        if k == 9 and n in imports:
            return imports[n], "ELF GLOB_DAT"
        return single(k, n), "disjoint compiler reference"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    choices = defaultdict(set)
    choices[9].update((slot(add), slot(other)))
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
    def by_unit(data):
        return {u+"."+str(j): val for (obj, j), val in data.items() for u, t in units.items() if t is obj}

    proof = dict(compiler_candidates=aliases, manifest_sha256=MANIFEST, parent_lock_sha256=BASE_LOCK,
                 alternate_lock=ALT_LOCK, alternate_manifest=ALT_MANIFEST,
                 locations=by_unit(locations), imports=imports, shared_slots=shared,
                 control_group=control_addr, message=message, grow=grow, finish=finish)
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
