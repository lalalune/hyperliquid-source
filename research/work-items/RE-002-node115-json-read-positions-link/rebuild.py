"""Link serde_json parser errors, read positions and memchr dispatch in Linux x86-64 node #115."""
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
PROJECT = HERE / "probe"
LOCK = "6846092839cfbd8a45dfcfbef47b4aca0a9a88442bf63fa735fc45af1355bb77"
RAW = HERE.parent / "RE-002-node115-json-raw-parser-link"
CONTROL = "669ae0f148abd17d672a66fb9f25200887fb0c3df4637e7c43e4e6b0d3f70d0f"
AUX = runpy.run_path(str(HERE.parent / "RE-002-node115-json-ordered-value-link/rebuild.py"))


def build(base, out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", PROJECT / "Cargo.toml", "--target-dir", out],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "release/deps"


def generate(base, directory, ordered, control, image):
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

    units = {i: unit(directory, "serde_json-*-cgu."+i+".rcgu.o") for i in ("00", "01", "04")}
    mem = unit(directory, "memchr-*-cgu.0.rcgu.o")
    other = {i: unit(ordered, "w7_serde_json_rmp_exact-*.serde_json-*-cgu."+i+".rcgu.o.rcgu.o")
             for i in ("00", "01", "02", "04")}
    value, de, reader = (units[i] for i in ("00", "01", "04"))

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
            addrs = [v+p-a+struct.unpack_from("<i", actual, p)[0] for p, k, a, name in fields]
            if link(v, raw, fields, addrs) == actual:
                choices[v] = addrs
        require(choices, 'no witness '+f[0])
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

    # Disjoint compiler sections identify their targets before any
    # target-side measured body byte is read.
    unexpected = witness(other["00"], 3)
    syntax = witness(other["02"], 20)
    witness(de, 12)
    decimal = witness(de, 19)
    witness(reader, 8)
    escape = witness(reader, 25)
    slow = witness(reader, 29)
    parse = witness(reader, 45)
    witness(reader, 47)
    deserialize = witness(other["01"], 43)
    drops = {}
    for key, index in (("01", 57), ("04", 27)):
        expected = single(4, sym(other[key], index)) if key == "01" else aligned(slow)
        drops[key] = witness(other[key], index, lambda xs: expected)
    require(drops["01"] != drops["04"] and aligned(drops["04"]) in seeds, "separate drop contexts")

    # Three distinct callers give the first three read::error starts.
    # The contiguous FDE chain to skip_to_escape isolates the remaining
    # 82 and 81 byte variants. The latter two have different lengths.
    order = {}
    for j in (16, 22, 13):
        order[j] = single(4, sym(reader, j))
    require(aligned(order[16]) == order[22] and aligned(order[22]) == order[13], "adjacent read errors")
    order[19] = aligned(order[13])
    order[10] = aligned(order[19])
    require(aligned(order[10]) == escape, "read errors lead into skip_to_escape")
    order[27] = aligned(escape)
    order[37] = aligned(drops["04"])
    require(aligned(order[27]) == slow and aligned(order[37]) == parse, "read positions bracketed")
    layout = {"00": {9: aligned(unexpected)},
              "01": {j: single(4, sym(de, j)) for j in (14, 44)}, "04": order}
    require(aligned(layout["01"][14]) == decimal and aligned(layout["01"][44]) == deserialize,
            "decimal and deserialize callers")
    require(all(layout[r["unit"]][r["section"]] == v for v, r in seeds.items()), "independent layout")

    # UnitVisitor::expecting produced a disjoint, linked 25-byte
    # body in the serde-format packet. Its only RELATIVE target
    # is the visitor vtable's fourth field.
    packet = HERE.parent / "RE-002-node115-json-serde-format-link"
    previous = json.loads((packet / "linked-comparison.json").read_bytes())
    require(previous["target_sha256"] == TARGET, "visitor target")
    entry, = [r for r in previous["records"] if "UnitVisitor" in r["source_symbol"]]
    visitor = entry["start"]
    blob = (packet / "linked-code.bin").read_bytes()[entry["offset"]:entry["offset"]+entry["length"]]
    require(digest(blob) == entry["sha256"] and at(visitor, len(blob)) == blob and
            frames[visitor]["end"] == visitor+len(blob), "visitor body")
    vt, = [p-24 for p, dest in links.items() if dest == visitor]
    (off, kind, addend, fmt), = value.rels(74)
    require((off, kind, addend) == (24, 1, 0) and "Expected" in symbol(value, fmt) and
            value.section(74) == at(vt, 32) == struct.pack("<QQQQ", 0, 0, 1, 0), "visitor table")

    # Resolve the read.rs descriptors by exact line and column.
    locations = {}
    for j in (82, 84, 86, 88, 94):
        name, = [s[0] for s in reader.syms if s[2] == j and s[4] == 24]
        (off, k, a, r), = reader.rels(j)
        n, line, col = struct.unpack_from("<QII", reader.section(j), 8)
        suffix = b"/src/read.rs"
        require(off == 0 and k == 1 and reader.section(r[2])[r[3]+a:r[3]+a+n].endswith(suffix),
                "compiler read.rs Location")
        hits = []
        for p, dest in links.items():
            if ro <= dest < ro+len(data) and data[dest-ro:dest-ro+256].split(b"\0", 1)[0].endswith(
                    b"/serde_json"+suffix):
                m, l, c = struct.unpack("<QII", at(p+8, 16))
                if (l, c) == (line, col) and 0 < m < 256 and at(dest, m).endswith(b"/serde_json"+suffix):
                    hits.append(dict(address=p, path=dest, length=m, line=l, column=c))
        locations[name], = hits

    # Reverse and count detectors share an 87-byte compiler sequence.
    # Resolve each by both complete, independently matched SIMD callees.
    dispatch = {}
    for detector, sse, avx in ((45, 49, 47), (63, 67, 65)):
        left, right = witness(mem, sse), witness(mem, avx)
        def select(xs):
            v, = [v for v in xs if all(v+p+4+struct.unpack("<i", at(v+p, 4))[0] == t
                                       for p, t in ((27, left), (63, right)))]
            return v
        address = witness(mem, detector, select)
        (p, k, a, r), = [f for f in mem.rels(detector) if f[0] == 70]
        name = symbol(mem, r)
        pointer = single(9, name)
        require(k == 9 and a == -4 and mem.section(r[2]) == bytes(8) and
                [(p, k, a, t[2]) for p, k, a, t in mem.rels(r[2])] == [(0, 1, 0, detector)] and
                links[links[pointer]] == address and slot(links[pointer]) == pointer,
                "detector GOT storage")
        dispatch[name] = dict(pointer=pointer, storage=links[pointer], detector=address, sse=left, avx=right)
    require(len(dispatch) == 2, "separate dispatch slots")

    def resolve(v, t, field, ref):
        p, k, a, n = field
        require(k in (2, 4, 9) and a == -4, "signed PC-relative field")
        if k == 2:
            if t is value:
                require(ref[2] == 74, "visitor vtable section")
                return vt, "visitor RELATIVE"
            return locations[n]["address"], "read.rs Location"
        if k == 4:
            if "position_of_index" in n:
                return order[27], "bracketed position_of_index"
            if "ErrorCode" in n:
                return drops[seeds[v]["unit"]], "drop in same codegen unit"
            require(n == "_Unwind_Resume", "unwind")
        if k == 9:
            if n in dispatch:
                return dispatch[n]["pointer"], "SIMD detector identity and GOT storage"
            if "10unexpected" in n:
                return slot(unexpected), "unexpected witness"
            if "6syntax" in n:
                return slot(syntax), "syntax witness"
        return single(k, n), "disjoint compiler caller"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    choices = defaultdict(set)
    # Hold all other crate versions and the probe constant. Compare
    # compiler lengths by method family, including all five read errors.
    old = {i: unit(control, "serde_json-*-cgu."+i+".rcgu.o") for i in units}
    negatives = {}
    for seed in seeds.values():
        key = seed["unit"]
        family = seed["source_symbol"].split("17h")[0]
        candidates = sorted((s[4], digest(old[key].symbol_bytes(s))) for s in old[key].syms
                            if s[1] == 2 and s[2] and s[0].split("17h")[0] == family)
        negatives[family] = candidates
        same = [h for length, h in candidates if length == seed["length"]]
        require(same == ([seed["source"]["body_sha256"]] if key == "00" else []),
                "memchr control sizes")
    require(sorted(len(a) for a in negatives.values()) == [0, 1, 1, 1, 1, 5], "control families")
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
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*9+[2], "source alias counts")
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
    proof = dict(compiler_candidates=aliases, starts=layout, locations=locations,
                 dispatch=dispatch, drops=drops, visitor=visitor, vtable=vt,
                 visitor_sha256=entry["sha256"], ordered_lock=AUX["LOCK"],
                 control_lock=CONTROL, control_methods=negatives)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=LOCK,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


def main():
    require(digest((PROJECT / "Cargo.lock").read_bytes()) == LOCK, "read probe")
    require(digest((RAW / "probe/Cargo.lock").read_bytes()) == CONTROL, "memchr control lock")
    for item in ("Cargo.toml", "src/lib.rs"):
        require((PROJECT / item).read_bytes() == (RAW / "probe" / item).read_bytes(), "constant probe")
    parser = argparse.ArgumentParser(description=__doc__)
    paths = parser.add_mutually_exclusive_group()
    paths.add_argument("--objects", type=Path)
    parser.add_argument("--ordered", type=Path)
    parser.add_argument("--control", type=Path)
    paths.add_argument("--build-dir", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        directory = args.objects or build(base, (args.build_dir or Path(tmp)).resolve())
        ordered = args.ordered or AUX["build"](base, (args.build_dir or Path(tmp)).resolve() / "aux")
        control = args.control or runpy.run_path(str(RAW / "rebuild.py"))["build"](
            base, (args.build_dir or Path(tmp)).resolve() / "control")
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), ordered.resolve(), control.resolve(), image)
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
