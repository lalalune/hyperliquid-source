"""Link serde_json BytesMut Number and itoa writers in Linux x86-64 node #115."""
import argparse
from collections import defaultdict
import json
import mmap
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
L = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-alloc-roles-link/rebuild.py"))
TARGET, digest, require, symbol, relocations = [L[k] for k in
    ("TARGET", "digest", "require", "symbol", "relocations")]
P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-randomstate-tls-link/rebuild.py"))
check_registry, link = (P[k] for k in ("check_registry", "link"))
PROBE = (
    ("probe.toml", "Cargo.toml", "797cdea84417c857205e7eb63c29a59b99fda43ec6238659c331e3ab3214c284"),
    ("probe.lock", "Cargo.lock", "e4a13954a8a7428d7f69fddcd93ef09e708b4ff9f46556980377ff915df68e01"),
    ("probe.rs", "src/main.rs", "ad7ac935b246b5555079ccb9efab8a660fb3c4e82e0e748d42aef0459af317ba"),
)


def build(base, out):
    path = out / "probe"
    (path / "src").mkdir(parents=True, exist_ok=True)
    for name, remote, _ in PROBE:
        (path / remote).write_bytes((HERE / name).read_bytes())
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", "x86_64-unknown-linux-gnu", "--manifest-path", path / "Cargo.toml",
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

    def unit(root, pattern):
        path, = root.glob(pattern)
        return prior["NAME"]["Object"](path.read_bytes())

    units = {k: unit(directory, f"node115_json_value_bytes-*.node115_json_value_bytes.*-cgu.{k}.rcgu.o")
             for k in ("1", "2")}
    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    evidence = []
    sites = defaultdict(list)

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

    def helper(folder, sha, offset, length):
        code = (base / ("RE-002-node115-"+folder+"-link") / "linked-code.bin").read_bytes()
        require(digest(code) == sha, "independent linked helper")
        witness = code[offset:offset+length]
        match, = [v for v in by_size[length] if at(v, length) == witness]
        evidence.append(dict(start=match, length=length, credited=False, sha256=digest(witness),
                             packet=folder, packet_sha256=sha, packet_offset=offset))
        return slot(match)

    put = helper("bytes-block", "6c4a4908e8ca22c900716799f92844d7282cc24a8b55fcb2f40672345901cf6f", 7468, 175)
    io = helper("serde-json-helper", "a0e93a63294416d45366c25a0e9e58b390a43ec21cf151f168b18cf684b7ac63", 19577, 120)
    zmij = helper("zmij-source", "41eab7fbae05c1b6cd8729625af204eca4421b31206614d3568f8af5c0a183a2", 1050, 945)

    one, two = units["1"], units["2"]
    require(len(seeds) == 17 and len({v for v in seeds if seeds[v]["length"] == 322}) == 11,
            "integer group size")
    decimal = two.section(47)
    require(decimal == one.section(34) == "".join(f"{i:02}" for i in range(100)).encode(), "decimal table")
    tables = []
    offset = data.find(decimal)
    while offset >= 0:
        tables.append(ro+offset)
        offset = data.find(decimal, offset+1)
    require(len(tables) == 34, "decimal copies")

    def descriptor(o, i):
        (offset, k, add, ref), = o.rels(i)
        payload = o.section(i)
        n, line, col = struct.unpack_from("<QII", payload, 8)
        blob = o.section(ref[2])[ref[3]+add:ref[3]+add+n]
        require((offset, k) == (0, 1) and len(payload) == 24 and len(blob) == n, "descriptor layout")
        return blob, (line, col)

    path, large = descriptor(two, 49)
    other, small = descriptor(one, 38)
    require(path == other and (path, large) == descriptor(one, 36)
            and (large, small) == ((224, 1), (215, 1))
            and path.endswith(b"/itoa-1.0.11/src/lib.rs"), "itoa paths and coordinates")
    ending = b"/z_vendor/itoa/src/lib.rs"
    require(data.count(ending) == 1, "one vendored path suffix")
    end = ro+data.index(ending)+len(ending)
    locations = defaultdict(list)
    rel, relo = section(b".data.rel.ro")
    for q, ptr in sorted(links.items()):
        if not end-512 <= ptr < end or not rel <= q <= rel+len(relo)-24:
            continue
        length, line, column = struct.unpack("<QII", at(q+8, 16))
        if length+ptr == end and at(ptr, length).endswith(ending):
            locations[line, column].append(q)
    require(set(locations) == {small, large} and len(locations[large])+len(locations[small]) == 38,
            "all observed itoa Locations")
    placements = {}
    anchors = {}
    controls = defaultdict(set)
    controls[2].update(tables)
    for rows in locations.values():
        controls[2].update(rows)

    def witness(v, j):
        s = method(two, j)
        source = two.symbol_bytes(s)
        require(v in by_size[len(source)], "disjoint integer witness")
        raw = at(v, len(source))
        fields = relocations(two, s)
        slots = [v+p-a+struct.unpack_from("<i", raw, p)[0] for p, k, a, n in fields]
        require(link(v, source, fields, slots) == raw, "external integer method")
        evidence.append(dict(start=v, source_symbol=s[0], length=len(source), source_sha256=digest(source),
                             fields=fields, bindings=slots, credited=False, sha256=digest(raw)))
        tab, t1, t2, position, sub, pos1, add = slots
        require(tab == t1 == t2 and tab in tables and position == pos1 and position in locations[large]
                and links[sub] in by_size[25] and links[add] in by_size[25] and sub != add,
                "external decimal table, Location and panic")
        anchors[v] = dict(table=tab, position=position, sub=sub, add=add)

    def nearest(q, options, limit):
        delta, match = min((abs(t-q), t) for t in options)
        require(delta <= limit and sum(abs(t-q) == delta for t in options) == 1,
                "unique local placement")
        return match

    # Three exact signed writers and one unsigned writer already
    # occupy the same runs of integer FDEs. None is credited here.
    for v in (0x243bda0, 0x25fb780, 0x50fbd50):
        witness(v, 20)
    witness(0x46ef580, 22)
    (sub, add), = {(r["sub"], r["add"]) for r in anchors.values()}
    for v, r in anchors.items():
        starts = [x for x in seeds if abs(v-x) <= 704]
        require(starts and all(seeds[x]["length"] in (321, 322) for x in starts), "adjacent integer writers")
        for x in starts:
            loc = nearest(r["position"], locations[small], 24) if seeds[x]["length"] == 321 else r["position"]
            placements[x] = dict(witness=v, table=r["table"], location=loc)

    def instructions(v):
        raw = at(v, frames[v]["end"]-v)
        result = {i.address-v: i for i in prior["MD"].disasm(raw, v)}
        evidence.append(dict(start=v, length=len(raw), credited=False, sha256=digest(raw)))
        return result

    def rip(op):
        require("rip" in op.op_str and op.disp_size == 4, "RIP relative reference")
        return op.address+op.size+op.disp

    # Each external function identifies one compiler region. Decode
    # its two LEAs and require unique nearby data and Location matches.
    peers = {}
    for v, x, y in ((0x1742120, 127, 134), (0x26e11f0, 1020, 1027), (0x2cac4d0, 170, 177),
                    (0x2e5cab0, 8047, 8054), (0x3d16bf0, 215, 222), (0x4302060, 144, 151),
                    (0x4779470, 279, 286), (0x595ac30, 223, 763), (0x5a5e290, 4557, 4564)):
        ops = instructions(v)
        require(ops[x].mnemonic == ops[y].mnemonic == "lea", "paired LEAs")
        a, b = rip(ops[x]), rip(ops[y])
        peers[v] = dict(offsets=[x, y], anchors=[a, b], table=nearest(a, tables, 512),
                        position=nearest(b, locations[large], 512))
    for v, r in seeds.items():
        if r["length"] == 522 or v in placements:
            continue
        w = nearest(v, peers, 65536)
        peer = peers[w]
        loc = peer["position"]
        if r["length"] == 321:
            loc = nearest(loc, locations[small], 24)
        placements[v] = dict(witness=w, table=peer["table"], location=loc)
    require(len(placements) == 16 and set(peers).issubset(p["witness"] for p in placements.values()),
            "all unsigned writers")

    # The disjoint Value writer identifies the Number edge and shared
    # payloads. Decode this function directly, without its prior report.
    value = 0x25bf910
    ops = instructions(value)
    require(ops[209].mnemonic == "jmp" and ops[209].bytes[0] == 0xe9, "Number branch")
    number = ops[209].operands[0].imm
    require(seeds[number]["length"] == 522 and all(rip(ops[p]) == put for p in (131, 1074))
            and rip(ops[1123]) == io and rip(ops[1141]) == sub, "Value shared calls")
    null, failure, loc = [rip(ops[p]) for p in (73, 1102, 1134)]
    message, axes = descriptor(two, 43)
    require(at(null, 4) == two.section(41) == b"null" and two.section(43)[8:] == at(failure+8, 16)
            and at(links[failure], len(message)) == message == b"failed to write whole buffer",
            "Number tokens and error data")
    path, axes = descriptor(two, 51)
    length, line, col = struct.unpack("<QII", at(loc+8, 16))
    require(path.endswith(b"/bytes-1.11.1/src/bytes_mut.rs") and (line, col) == axes == (1178, 9)
            and at(links[loc], length).endswith(b"/z_vendor/bytes/src/bytes_mut.rs"),
            "bytes Location")
    signed = nearest(number, [v for v in anchors if frames[v]["end"]-v == 366], 131072)
    unsigned, = [t for t, r in placements.items() if r["witness"] == signed and seeds[t]["length"] == 322]
    placement = dict(value=value, number=number, signed=signed, unsigned=unsigned,
                     null=null, failure=failure, location=loc, compiler_line=line, node_line=line,
                     column=col, compiler_length=len(path), node_length=length,
                     put=put, io=io, zmij=zmij, sub=sub, add=add)

    def resolve(v, obj, field, r):
        p, k, a, n = field
        require(a == -4, "PC addend")
        if k == 9:
            if "panic_const_sub_overflow" in n:
                return sub, "subtraction panic"
            if "panic_const_add_overflow" in n:
                return add, "addition panic"
            require(v == number, "numeric sink")
            if "9put_slice" in n:
                return put, "put_slice"
            if "5Error2io" in n:
                return io, "error conversion"
            require("write_to_zmij_buffer" in n, "zmij")
            return zmij, "floating number"
        if k == 4:
            require(v == number and r[2] in (20, 22), "Number integer dispatch")
            return (signed if r[2] == 20 else unsigned), "nearest integer group"
        require(k == 2, "data reference")
        if v == number:
            require(r[2] in (41, 43, 51), "Number data")
            return {41: null, 43: failure, 51: loc}[r[2]], "Value data"
        if obj.section(r[2]) == decimal:
            return placements[v]["table"], "local decimal table"
        require(descriptor(obj, r[2])[1] == (small if seeds[v]["length"] == 321 else large), "itoa Location")
        return placements[v]["location"], "local itoa Location"

    def roles(obj, s):
        out = []
        for p, k, a, ref in obj.rels(s[2]):
            if k == 2:
                key = obj.section(ref[2])
                if obj.rels(ref[2]):
                    key = descriptor(obj, ref[2])
            else:
                key = symbol(obj, ref).split("17h")[0]
            out.append((p, k, a, key))
        return out

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = controls
    choices[4].update(anchors)
    choices[4].update(placements)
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
                    require(roles(o, candidate) == roles(t, s), "alias field roles")
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           same_fields=relocations(o, candidate) == fields))
    require(sorted(len(x) for x in aliases.values()) == [1]*5+[2]*12, "source alias counts")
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
                                method="compiler integer writers and Value branch",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, unsigned_writers=placements, signed_and_unsigned=anchors,
                 number=placement, external_sites=peers, decimal_tables=tables, decimal_sha256=digest(decimal),
                 locations={str(k): v for k, v in locations.items()})
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), probe=PROBE,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses=evidence, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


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
    for name, _, sha in PROBE:
        require(digest((HERE / name).read_bytes()) == sha, "locked probe")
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
