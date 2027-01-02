"""Link the serde_json Value parser, map visitor and cleanups in Linux x86-64 node #115."""
import argparse
from collections import defaultdict
import json
import mmap
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
L = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-alloc-roles-link/rebuild.py"))
TARGET, digest, require, symbol, relocations = [L[k] for k in
    ("TARGET", "digest", "require", "symbol", "relocations")]
P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-randomstate-tls-link/rebuild.py"))
check_registry, ordinary = (P[k] for k in ("check_registry", "link"))
PROJECT = HERE.parent / "RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact"
BASE_LOCK = "730bd454d76ed4b2447f0951ec37d7aca44f74fdb5926d12f19017b68ef57b1a"


LOCK = "1016c0515946cf967f2fa1d1924f01e4bc2e149783bb314486aab58c708a45f6"
MANIFEST = "7c7562fbc8fb4bed20860fe7c7ddcdd47e166c49916c2a44074e3feee955a68f"


def probe(out):
    manifest = (PROJECT / "Cargo.toml").read_bytes().replace(
        b'["raw_value"]', b'["raw_value", "unbounded_depth", "preserve_order"]')
    require(digest(manifest) == MANIFEST, "serde_json features")
    path = out / "ordered"
    path.mkdir(parents=True, exist_ok=True)
    (path / "Cargo.toml").write_bytes(manifest)
    require(digest((HERE / "ordered.lock").read_bytes()) == LOCK, "ordered lock")
    shutil.copy2(HERE / "ordered.lock", path / "Cargo.lock")
    shutil.copytree(PROJECT / "src", path / "src", dirs_exist_ok=True)
    return path / "Cargo.toml"


def build(base, out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", "x86_64-unknown-linux-gnu", "--manifest-path", probe(out),
                    "--target-dir", out], env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "x86_64-unknown-linux-gnu/release/deps"


def link(v, raw, fields, slots):
    """R_X86_64_GOTTPOFF relaxations include the MOVs into r13 and r14."""
    if all(k != 22 for _, k, _, _ in fields):
        return ordinary(v, raw, fields, slots)
    raw = bytes(raw)
    code = bytearray(raw)
    mapping = {bytes.fromhex("4c8b35"): bytes.fromhex("49c7c6"),
               bytes.fromhex("4c8b2d"): bytes.fromhex("49c7c5")}
    for f, q in zip(fields, slots, strict=True):
        p, k, a, n = f
        if k == 22 and raw[p-3:p] in mapping:
            require(a == -4 and raw[p:p+4] == bytes(4), "compiler TLS instruction")
            code[p-3:p+4] = mapping[raw[p-3:p]]+struct.pack("<i", q)
        else:
            code = bytearray(ordinary(v, bytes(code), [f], [q]))
    return bytes(code)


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

    units = {key: unit("serde_json", key) for key in ("00", "01", "02", "05", "06", "07", "08", "11")}

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    def sym(t, i):
        return method(t, i)[0]

    def single(k, name):
        q, = {q for _, _, q in sites[k, name]}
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

    display, parser, error, visitor, common, indexmap, option, insert = units.values()
    # Compiler order and disjoint code identify the 16-byte-aligned FDE chains.
    predecessors = {aligned(v): v for v in frames}
    placements = {}

    def place(obj, key, addr):
        require(addr in frames and (obj, key) not in placements, "unique FDE placement")
        placements[obj, key] = addr
        return addr

    def before(next_addr, size):
        v = predecessors[next_addr]
        require(frames[v]["end"]-v == size, "adjacent method size")
        return v

    def following(v, size):
        q = aligned(v)
        require(before(q, frames[v]["end"]-v) == v and
                frames[q]["end"]-q == size, "following FDE")
        return q

    # Disjoint JSON code resolves shared symbols. No measured body contributes
    # even one byte to this scan.
    previous = witness(parser, 3)
    entry = place(parser, 6, following(previous, 365))
    number = witness(parser, 9)
    require(aligned(entry) == number, "from_trait order")
    decimal = witness(parser, 16)
    integer = place(parser, 18, witness(parser, 18))
    require(aligned(decimal) == integer, "number parser order")
    raw = witness(parser, 30)
    fail = single(4, sym(parser, 38))
    require(single(4, sym(parser, 11)) == aligned(number), "peek_error order")
    value = place(parser, 43, following(fail, 3460))
    result = place(parser, 48, following(value, 93))
    buckets = place(parser, 51, witness(parser, 51, lambda xs: aligned(result)))
    first = place(parser, 54, following(buckets, 529))
    drop = place(parser, 57, witness(parser, 57, lambda xs: aligned(first)))
    vec = place(parser, 60, witness(parser, 60, lambda xs: aligned(drop)))
    key = place(parser, 65, witness(parser, 65, lambda xs: aligned(vec)))
    seed = place(parser, 67, witness(parser, 67, lambda xs: aligned(key)))
    string = place(parser, 75, witness(parser, 75, lambda xs: aligned(seed)))
    require(single(4, sym(parser, 65)) == key, "map key link")
    make = witness(error, 11)
    custom = place(error, 42, witness(error, 42))
    require(aligned(make) == single(4, sym(error, 14)), "fix_position follows make_error")
    fmt = witness(display, 22)
    front = place(display, 19, before(fmt, 529))
    io = witness(display, 16, lambda xs: before(front, 206))
    place(display, 13, witness(display, 13, lambda xs: before(io, 203)))

    outer = witness(option, 15)
    recursive = place(common, 13, single(4, sym(common, 13)))
    large = place(common, 10, before(recursive, 240))
    bucket = single(4, sym(common, 16))
    require(following(recursive, 40) == bucket, "single bucket")
    small = single(4, sym(option, 7))
    wrapper = witness(option, 5, lambda xs: before(small, 60))
    slow = witness(common, 7, lambda xs: single(4, sym(common, 7)))
    require(following(slow, 25) == before(large, 25), "storage order")
    tls, = {n for p, k, a, n in relocations(option, method(option, 5)) if k == 22}
    disp = single(22, tls)
    filesz, memsz, align = P["geometry"](image)
    require(filesz < memsz+disp <= memsz-24 and disp % 8 == 0 and len(sites[22, tls]) == 2,
            "two disjoint TLS uses and PT_TLS")
    hash_key = place(indexmap, 18, witness(indexmap, 18))
    write = single(4, sym(indexmap, 15))
    token = place(visitor, 32, witness(visitor, 32, lambda xs: before(hash_key, 366)))
    require(following(write, 366) == token, "hasher write")
    map_drop = place(visitor, 16, before(write, 315))
    second = place(visitor, 13, before(map_drop, 529))
    nested = place(visitor, 10, witness(visitor, 10, lambda xs: before(second, 203)))
    visit = place(visitor, 7, before(nested, 2397))

    def nearest(v):
        def select(xs):
            ordered = sorted(xs, key=lambda x: abs(x-v))
            require(len(xs) == 1 or abs(ordered[0]-v) < abs(ordered[1]-v), "unique nearest")
            return ordered[0]
        return select

    insert_full = place(insert, 11, witness(insert, 11, nearest(hash_key)))
    tail = place(insert, 9, before(insert_full, 40))
    final = place(insert, 6, before(tail, 529))
    place(insert, 3, witness(insert, 3, lambda xs: before(final, 203)))
    grow = witness(common, 25, nearest(recursive))
    require(all(placements[units[r["unit"]], r["section"]] == v for v, r in seeds.items()),
            "independent starts")
    require(len({front, first, second, final}) == 4, "four distinct recursive drop specializations")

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

    # All 33 entries in the compiler jump table are relative to its
    # eventual start. Build the whole table before searching .rodata.
    dispatch = bytearray(parser.section(45))
    require(dispatch == bytes(132) and len(parser.rels(45)) == 33, "value dispatch")
    for i, (p, k, a, s) in enumerate(parser.rels(45)):
        require((i*4, 2, 43) == (p, k, s[2]) and p <= a < 3460+p, "dispatch entry")
        struct.pack_into("<i", dispatch, p, value+a-p)
    matches = []
    first_target, = struct.unpack_from("<i", dispatch)
    for start in range(0, len(data)-len(dispatch)+1, 4):
        if data[start:start+4] == struct.pack("<i", first_target-ro-start):
            if all(struct.unpack_from("<i", data, start+i)[0]+ro+start ==
                   struct.unpack_from("<i", dispatch, i)[0] for i in range(0, 132, 4)):
                matches.append(ro+start)
    jump, = matches
    table = b"".join(struct.pack("<i", struct.unpack_from("<i", dispatch, i)[0]-jump)
                     for i in range(0, 132, 4))
    require(at(jump, len(table)) == table, "all dispatch targets")
    # .data.rel.ro Location records follow the referenced read.rs
    # Location in the compiler object. Preserve the observed directory,
    # file-length and read.rs line differences.
    read = single(2, next(symbol(parser, r) for p, k, a, r in parser.rels(30) if r[2] == 98))
    locations = {}
    for j, pos, suffix in ((98, read, b"read.rs"), (100, read+24, b"de.rs"), (102, read+48, b"de.rs")):
        (p, k, a, r), = parser.rels(j)
        path = parser.section(r[2])[r[3]+a:].split(b"\0", 1)[0]
        length, line, col = struct.unpack_from("<QII", parser.section(j), 8)
        n, l, c = struct.unpack("<QII", at(pos+8, 16))
        require((p, k) == (0, 1) and len(path) == length and path.endswith(b"/src/"+suffix)
                and at(links[pos], n).endswith(b"/z_vendor/serde_json/src/"+suffix) and c == col and
                (line == l if j != 98 else (line, l) == (597, 570)), "Location roles")
        locations[j] = dict(address=pos, source=[length, line, col], target=[n, l, c])
    require(links[read+24] == links[read+48], "same parser file")
    # The visitor's empty IndexMap starts with an empty control group.
    # It follows the token parser's read.rs Location in data.rel.ro.
    token_location = single(2, next(symbol(visitor, r) for p, k, a, r in visitor.rels(32) if r[2] == 39))
    empty = token_location+24
    (p, k, a, r), = visitor.rels(43)
    group = visitor.section(r[2])[r[3]+a:r[3]+a+16]
    require(at(token_location, 24) == at(read, 24) and links[token_location] == links[read] and
            (p, k) == (0, 1) and visitor.section(43) == at(empty, 32) == bytes(32) and
            group == at(links[empty], 16) == b"\xff"*16, "empty map control group")
    grow_slot = slot(grow)
    external = {sym(obj, j): q for (obj, j), q in placements.items()
                if (obj, j) in ((parser, 6), (parser, 43), (parser, 65), (parser, 67), (parser, 75),
                                (error, 42), (visitor, 7), (indexmap, 18), (insert, 11))}
    require(len(external) == 9, "named code edges")

    def resolve(v, t, field, ref):
        p, k, a, n = field
        if k == 4 and (t, ref[2]) in placements:
            return placements[t, ref[2]], "same compiler unit and FDE chain"
        if k == 4 and n in external:
            return external[n], "cross-unit compiler symbol and FDE chain"
        if k == 9 and n == sym(common, 25):
            return grow_slot, "nearest growth body and unique GOT slot"
        if k == 2 and t is parser and ref[2] == 45:
            return jump, "complete relative dispatch table"
        if k == 2 and t is parser and ref[2] in locations:
            return locations[ref[2]]["address"], "ordered source Locations"
        if k == 2 and t is visitor and ref[2] == 43:
            return empty, "adjacent checked empty map"
        require(sites[k, n], "missing disjoint binding " + n)
        return single(k, n), "disjoint compiler reference"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    choices = defaultdict(set)
    choices[22].update((disp-8, disp+8, disp-16, disp+16))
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
    require([len(aliases[v]) for v in sorted(seeds)] == [4, 1, 1, 1, 4, 1, 1, 4, 1, 4, 2], "source alias counts")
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
    proof = dict(compiler_candidates=aliases, manifest_sha256=MANIFEST, parent_lock_sha256=BASE_LOCK,
                 jump_table=dict(address=jump, bytes=table.hex()), locations=locations,
                 empty_map=dict(address=empty, control=links[empty], control_bytes=group.hex()),
                 tls=dict(offset=disp, wrapper=wrapper, initializer=slow, filesz=filesz, memsz=memsz, align=align),
                 grow=dict(body=grow, slot=grow_slot), read=read,
                 linked_methods=[dict(unit=u, section=j, address=q)
                                 for (obj, j), q in placements.items() for u, o in units.items() if o is obj])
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
