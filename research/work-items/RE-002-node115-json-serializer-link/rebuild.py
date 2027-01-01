"""Rebuild node #115 serde_json PrettyFormatter, serialize_entry and escaped strings."""
import argparse
from collections import defaultdict
import json
import mmap
import os
import subprocess
from pathlib import Path
import runpy
import tempfile
import struct


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-002-node115-clap-alloc-roles-link"
L = runpy.run_path(str(SOURCE / "rebuild.py"))
TARGET, RANGE, digest, require, symbol, relocations, apply = [L[k] for k in
    ("TARGET", "RANGE", "digest", "require", "symbol", "relocations", "apply")]


P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-randomstate-tls-link/rebuild.py"))
check_registry, link = (P[k] for k in ("check_registry", "link"))
PROBE = HERE.parent / "RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact"


def build(base, out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", "x86_64-unknown-linux-gnu", "--manifest-path", PROBE / "Cargo.toml", "--target-dir", out],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "x86_64-unknown-linux-gnu/release/deps"


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    links = prior["PREV"]["relative_relocations"](image)

    def body(t):
        require(t not in seeds, "measured entry as witness")
        return prior["read_va"](image, t, frames[t]["end"]-t)

    def unit(key):
        path, = directory.glob("w7_serde_json_rmp_exact-*.serde_json-*-cgu."+key+".rcgu.o.rcgu.o")
        return path, prior["NAME"]["Object"](path.read_bytes())

    units = {str(i).zfill(2): unit(str(i).zfill(2))[1] for i in range(11)}

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    evidence = []
    sites = defaultdict(list)
    decoder = L["cs"].Cs(L["cs"].CS_ARCH_X86, L["cs"].CS_MODE_64)

    def witness(unit, index, expected=None, size=None, blocks=None):
        """Find a unique FDE by complete source intervals outside all measurements."""
        f = method(unit, index)
        source = unit.symbol_bytes(f)
        blocks = blocks or [(0, len(source), 0)]
        boundaries = {x.address for x in decoder.disasm(source, 0)} | {len(source)}
        fields = relocations(unit, f)
        parts = []
        for lo, hi, shift in blocks:
            require(lo in boundaries and hi in boundaries, "compiler instruction boundaries")
            rels = [(p, k, a, n) for p, k, a, n in fields if lo <= p < hi]
            require(all(p+4 <= hi for p, k, a, n in rels), "no partial field")
            parts.append((lo, hi, shift, rels))
        matches = []
        for v, fr in frames.items():
            if v in seeds or fr["end"]-v != (size or len(source)):
                continue
            b = body(v)
            if size:
                target_bounds = {i.address for i in decoder.disasm(b, 0)} | {len(b)}
                if any(lo+s not in target_bounds or hi+s not in target_bounds for lo, hi, s in blocks):
                    continue
            traces = []
            for lo, hi, shift, rels in parts:
                predicted = bytearray(source[lo:hi])
                entries = []
                for p, k, a, n in rels:
                    j = p+shift
                    x = struct.unpack_from("<i", b, j)[0]
                    q = v+j-a+x
                    h = p-lo
                    require(k in (2, 4, 9) and source[p:p+4] == bytes(4), "compiler field")
                    struct.pack_into("<i", predicted, h, q+a-v-j)
                    entries.append(dict(source_offset=p, offset=j, name=n, kind=k, addend=a, address=q))
                if predicted != b[lo+shift:hi+shift]:
                    break
                traces.append(dict(lo=lo, hi=hi, shift=shift, sha256=digest(predicted), fields=entries))
            if len(traces) == len(parts):
                matches.append((v, traces))
        candidates = sorted(t for t, _ in matches)
        if expected is not None:
            matches = [(v, b) for v, b in matches if v == expected]
        require(len(matches) == 1, f"witness {index}: {len(candidates)} candidates, {len(matches)} retained")
        (addr, traces), = matches
        evidence.append(dict(candidates=candidates, symbol=f[0], start=addr, length=len(body(addr)), source_length=len(source),
                             source_sha256=digest(source), sha256=digest(body(addr)), blocks=traces,
                             credited=False))
        for trace in traces:
            for entry in trace["fields"]:
                sites[entry["kind"], entry["name"]].append((addr, entry["offset"], entry["address"]))
        return addr

    def section(name):
        at, = struct.unpack_from("<Q", image, 40)
        stride, count, strings = struct.unpack_from("<HHH", image, 58)
        secs = [struct.unpack_from("<IIQQQQIIQQ", image, at+i*stride) for i in range(count)]
        names = image[secs[strings][4]:secs[strings][4]+secs[strings][5]]
        s, = [s for s in secs if names[s[0]:].split(b"\0", 1)[0] == name]
        return s[3], image[s[4]:s[4]+s[5]]

    ro, data = section(b".rodata")
    base_rel, relro = section(b".data.rel.ro")
    got, got_data = section(b".got")

    def slot(q):
        x, = [p for p, dest in links.items() if dest == q and got <= p < got+len(got_data)]
        return x

    def locate(payload):
        p = data.find(payload)
        require(p >= 0 and data.find(payload, p+1) == -1, "unambiguous literal")
        return ro+p

    def at(v, n):
        return prior["read_va"](image, v, n)

    end_object, pretty, compact, compact_escape, pretty_escape = sorted(seeds)
    fmt, ser = units["00"], units["06"]

    def sym(t, i):
        return method(t, i)[0]

    def single(k, name):
        q, = {q for _, _, q in sites[k, name]}
        return q

    def aligned(v):
        return (frames[v]["end"]+15) & ~15

    # Three outside users are larger or differently optimized than
    # the available templates. Only the listed exact blocks supply
    # named references. All call sites are checked on both sides.
    display = witness(fmt, 19, size=3111,
                      blocks=[(2553, 2642, -401), (2648, 2725, -401), (2760, 2849, -401),
                              (2855, 2932, -401), (3590, 3801, -853)])
    long = witness(ser, 3, size=2324,
                   blocks=[(585, 788, -16), (912, 1184, -16), (1197, 1214, -16),
                           (1424, 1754, -16), (1787, 2011, -16), (2026, 2340, -16)])
    short = witness(ser, 8, size=1129,
                    blocks=[(0, 39, 0), (208, 296, 0), (307, 323, 2), (384, 406, 0),
                            (501, 867, 0), (1024, 1129, 0)])
    order = [long, short, pretty, compact, compact_escape, pretty_escape]
    require([aligned(v) for v in order[:-1]] == order[1:] and
            aligned(display) == end_object, "ordered code sections")
    # Re-evaluate both Value::serialize roles from their respective
    # external callers. Each has the same number of recursive and
    # format_escaped_str calls as its source. Their lengths differ.
    routes = {}
    for section_id, fmt_id in ((36, 25), (31, 21)):
        name = sym(ser, section_id)
        dest = single(4, name)
        require(len(sites[4, name]) == (1 if section_id == 36 else 2), "Value sites")
        escape = sym(ser, fmt_id)
        calls = []
        for ins in decoder.disasm(body(dest), dest):
            if ins.bytes[0] == 0xe8 and ins.size == 5:
                call = ins.address+5+struct.unpack_from("<i", ins.bytes, 1)[0]
                if call == dest or call in (compact_escape, pretty_escape):
                    calls.append((ins.address+1-dest, call))
        target, = {q for p, q in calls if q != dest}
        projected = [(p, target if n == escape else dest)
                     for p, k, a, n in relocations(ser, method(ser, section_id))
                     if k == 4 and n in (escape, name)]
        require([q for p, q in projected] == [q for p, q in calls] and len(calls) >= 3,
                "recursive and string calls")
        for p, q in calls:
            if q == target:
                sites[4, escape].append((dest, p, q))
        evidence.append(dict(start=dest, symbol=name, length=len(body(dest)), sha256=digest(body(dest)),
                             source_length=method(ser, section_id)[4], calls=calls,
                             projected_calls=projected, credited=False))
        routes[section_id] = dict(value=dest, escape=target)
    require(routes[36]["escape"] == pretty_escape and routes[31]["escape"] == compact_escape,
            "escape aliases")
    drop_symbol = sym(fmt, 13)
    drop = witness(fmt, 13, single(4, drop_symbol))
    io = witness(units["03"], 17)
    require(slot(io) == single(9, sym(units["03"], 17)), "error constructor")
    path, = directory.glob("w7_serde_json_rmp_exact-*.core-*.rcgu.o")
    core = prior["NAME"]["Object"](path.read_bytes())
    panic = witness(core, 92)
    require("panicking5panic" in sym(core, 92), "panic")
    # Order the non-mergeable literals in each object. The two
    # codegen units have distinct copies of '}' and newline.
    def packed(t, order):
        blob = b"".join(t.section(j) for j in order)
        q = locate(blob)
        addresses = {}
        for j in order:
            require(t.secs[j]["flags"] == 2, "unmerged section")
            addresses[t, j] = q
            q += len(t.section(j))
        return addresses

    values = packed(fmt, (28, 29, 30, 32, 33, 34, 38))
    values.update(packed(ser, (41, 42, 44, 45, 46, 48, 49, 50, 51, 52, 55, 60, 61, 64)))
    require(values[fmt, 29] != values[ser, 44] and values[fmt, 38] != values[ser, 55], "repeated data")
    require(values[ser, 42] == values[ser, 41]+256 and len(ser.section(42)) == 16, "digit pair")
    external = {s[0] for s in fmt.syms if s[2] == 34 and s[1] == 1}
    message, = external
    require(single(2, message) == values[fmt, 34], "shared formatter message")
    table_names = {s[0]: slot(values[ser, s[2]]) for s in ser.syms if s[1] == 1 and s[2] in (41, 42)}
    require(len(table_names) == 2, "escape tables")

    # Each coordinate record contains a relocation to the vendor
    # path, the path length and the compiler's two u32 coordinates.
    other_locations = []

    def locations(t, order):
        path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs"
        ptr = locate(path+b"\0")
        bases = []
        for j in order:
            (p, k, a, f), = t.rels(j)
            original = t.section(f[2])[a+f[3]:].split(b"\0", 1)[0]
            require((p, k) == (0, 1) and original.endswith(b"/serde_json-1.0.154/src/ser.rs")
                    and len(original) == struct.unpack_from("<Q", t.section(j), 8)[0], "path identity")
        for q, x in links.items():
            if x != ptr or not base_rel <= q < base_rel+len(relro):
                continue
            if all(links.get(q+24*i) == ptr and
                   at(q+24*i+8, 16) == struct.pack("<Q", len(path))+t.section(j)[16:]
                   for i, j in enumerate(order)):
                bases.append(q)
        if t is ser:
            require(len(bases) == 2, "two ser.rs runs")
            anchors = {}
            for p, k, a, f in t.rels(3):
                if k == 2 and f[2] in (56, 62):
                    anchors[f[2]] = single(k, symbol(t, f))
            require(set(anchors) == {56, 62}, "two externally called locations")
            start, = [q for q in bases if all(q+order.index(j)*24 == a for j, a in anchors.items())]
            other_locations.extend(q+24*i for q in bases if q != start for i in range(len(order)))
        else:
            start, = bases
        return {(t, j): start+24*i for i, j in enumerate(order)}

    values.update(locations(fmt, (36, 39)))
    values.update(locations(ser, (53, 56, 58, 62, 65)))
    require(values[ser, 53] != values[fmt, 36] and ser.section(53)[16:] == fmt.section(36)[16:],
            "subtraction aliases")
    # Each preceding external function supplies a table address,
    # independently of all five measured code and data references.
    def table(t, i, j):
        field, = {n for p, k, a, n in relocations(t, method(t, i))
                  if any(p == r and f[2] == j for r, _, _, f in t.rels(i))}
        return single(2, field)

    table0 = table(fmt, 19, 21)
    table1 = table(ser, 3, 5)
    table2 = table(ser, 8, 10)
    require(table2 == table1+len(ser.section(5)), "adjacent sequence tables")
    values[fmt, 26] = table0+len(fmt.section(21))
    require(values[fmt, 26]+len(fmt.section(26)) == values[fmt, 28], "pretty table extent")
    q = table2+len(ser.section(10))
    for i in (14, 19, 23, 27):
        values[ser, i] = q
        q += len(ser.section(i))
    tables = {}
    for t, i, j, v in ((fmt, 24, 26, end_object), (ser, 12, 14, pretty),
                       (ser, 17, 19, compact), (ser, 21, 23, compact_escape),
                       (ser, 25, 27, pretty_escape)):
        q = values[t, j]
        offsets = {x.address for x in decoder.disasm(t.symbol_bytes(method(t, i)), 0)}
        original = t.section(j)
        data_out = bytearray(original)
        symbols = t.rels(j)
        require(original == bytes(4*len(symbols)), "source table")
        subtables = sorted({f[3]+a+4 for p, k, a, f in t.rels(i) if f[2] == j and k == 2})
        require(subtables == list(range(0, len(original), 16)), "four-way tables")
        for h, (p, k, a, f) in enumerate(symbols):
            require((p, k, f[2]) == (h*4, 2, i) and f[3]+a-(p % 16) in offsets, "jump table target")
            struct.pack_into("<i", data_out, p, v+f[3]+a-p-q)
        require(at(q, len(original)) == data_out and at(q+4, len(original)) != data_out, "table positions")
        tables[j] = dict(address=q, start=v, entries=len(symbols), offsets=subtables, sha256=digest(data_out),
                         source_sha256=digest(original))

    def resolve(v, t, field, ref):
        p, k, a, n = field
        if k == 2:
            if n in external:
                return values[fmt, 34], "external error text"
            j = ref[2]
            kind = "table" if j in tables else "Location" if len(t.section(j)) == 24 else "literal"
            return values[t, j], kind
        if k == 9 and n in table_names:
            return table_names[n], "ordered GOT tables"
        if k == 9 and n == sym(core, 92):
            return slot(panic), "core panic"
        return single(k, n), "outside reference"

    methods = {}
    alternatives = defaultdict(set)
    proof_kind = {}
    for v, row in seeds.items():
        unit = units[row["unit"]]
        s = method(unit, row["section"])
        raw = unit.symbol_bytes(s)
        require(row["source_symbol"] == s[0] and digest(raw) == row["source"]["body_sha256"] and
                len(raw) == row["length"] == frames[v]["end"]-v, "source section and complete FDE")
        fields = relocations(unit, s)
        slots = []
        for field, (_, _, _, ref) in zip(fields, unit.rels(s[2]), strict=True):
            addr, role = resolve(v, unit, field, ref)
            slots.append(addr)
            proof_kind[v, field[0]] = role
        for (_, k, _, _), q in zip(fields, slots):
            alternatives[k].add(q)
        methods[v] = unit, s, raw, fields, slots, link(v, raw, fields, slots)
    alternatives[2].update(values.values())
    alternatives[2].update(other_locations)
    alternatives[4].update(next(x["candidates"] for x in evidence if x["start"] == drop))
    aliases = defaultdict(list)
    for key, obj in sorted(units.items()):
        for candidate in obj.syms:
            if candidate[1] != 2 or not candidate[2]:
                continue
            for v, (owner, chosen, b, fields, _, _) in methods.items():
                if candidate[4] == len(b) and obj.symbol_bytes(candidate) == b:
                    equivalent = relocations(obj, candidate) == fields
                    aliases[v].append(dict(unit=key, section=candidate[2], symbol=candidate[0],
                                           same_fields=equivalent))
    require([len(aliases[v]) for v in sorted(methods)] == [1, 1, 1, 2, 2],
            "source candidates")
    require(all(any(x["symbol"] == r["source_symbol"] for x in aliases[v])
                for v, r in seeds.items()), "selected compiler definitions")
    swaps = {}
    for a, b in ((pretty_escape, compact_escape), (compact_escape, pretty_escape)):
        _, _, raw, fields, slots, _ = methods[b]
        alternate = link(a, raw, fields, slots)
        swaps[a] = sum(x != y for x, y in zip(alternate, methods[a][5], strict=True))
        require(swaps[a] > 0, "exchanged escaped-string definitions")
    records, linked, sources = [], bytearray(), bytearray()
    groups = []
    for v, (unit, s, raw, fields, slots, code) in sorted(methods.items()):
        target = prior["read_va"](image, v, len(code))
        require(code == target and prior["read_va"](image, v+1, len(code)) != code, "raw body")
        def wrong(data):
            diff = sum(a != b for a, b in zip(data, target))
            require(diff and len(data) == len(target), "negative control")
            return diff

        refs, controls = [], []
        for i, (p, k, a, n) in enumerate(fields):
            changed = slots.copy()
            changed[i] += 8
            controls.append(wrong(link(v, raw, fields, changed)))
            options = alternatives[k].copy()

            alts = sorted(options-{slots[i]})
            failures = []
            for q in alts:
                changed[i] = q
                failures.append(wrong(link(v, raw, fields, changed)))
            groups.append(dict(kind=k, name=n, address=slots[i],
                               sites=[(t, j) for t, j, x in sites[k, n] if x == slots[i]]))
            refs.append(dict(method=proof_kind[v, p], index=len(groups)-1,
                             alternatives=alts, wrong_alias_mismatches=failures))
        row = seeds[v]
        require(row["source"]["offset"] == len(sources), "source interval")
        records.append(dict(id=row["id"], start=v, length=len(code), end=v+len(code), source_symbol=s[0],
                            dependency=row["dependency"], source_sha256=digest(raw), sha256=digest(code),
                            offset=len(linked), source_offset=len(sources), fields=fields, bindings=slots,
                            references=refs, before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            section=s[2], source_candidates=len(aliases[v]), unwind=prior["profile"](image, frames[v], unit, s, links),
                            new=row["new"], start_evidence=dict(
                                method="FDE and source extent" if row["new"] else "registered FDE",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(raw)
    proof = dict(references=[x["start"] for x in evidence], compiler_candidates=aliases,
                 tables=tables, data_roles={u: {i: v for (t, i), v in values.items() if t is obj}
                                             for u, obj in sorted(units.items()) if obj in (fmt, ser)},
                 routes=routes, alternate_locations=other_locations, exchanged_aliases=swaps)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=digest((PROBE / "Cargo.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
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
