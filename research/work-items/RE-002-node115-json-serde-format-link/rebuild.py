"""Link the serde_core diagnostic and format methods in Linux x86-64 node #115."""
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
PROJECT = HERE.parent / "RE-002-node115-thinlto-wave3-census/w3_matrix"
LOCK = "898d3b0c71e4b2cbcb06622139537647d36530a01bcbd0fb474a2e10db714a59"


def build(base, out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", "x86_64-unknown-linux-gnu", "--manifest-path", PROJECT / "Cargo.toml",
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
        path, = sorted(directory.glob("thinlto_w3_matrix-*."+name+"-*-cgu."+key+".rcgu.o.rcgu.o"))
        return prior["NAME"]["Object"](path.read_bytes())

    serde, runtime = (unit(name, "0") for name in ("serde_core", "core"))
    units = {"0": serde}

    def method(obj, i):
        matches = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        if obj is runtime and i == 267:
            matches = [s for s in matches if "3impy" in s[0]]
        s, = matches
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

    def literal(payload):
        p = data.find(payload)
        require(p >= 0 and data.find(payload, p+1) == -1, "unique literal")
        return ro+p

    char = witness(serde, 5)
    string = witness(serde, 6)
    require(aligned(char) == string, "adjacent Write witnesses")
    placements = {}
    previous = string
    for j in (23, 27, 25, 29, 31, 32, 34, 36, 41):
        previous = aligned(previous)
        require(frames[previous]["end"]-previous == method(serde, j)[4], "ordered methods")
        placements[j] = previous
    # The two disjoint Write implementations identify the only vtable
    # with these entries. The next table holds UnitVisitor::expecting.
    vt, = [p-24 for p, x in links.items() if x == string and links.get(p+8) == char and
           links.get(p+16) == placements[29]]
    require(at(vt, 48) == serde.section(86) and at(vt+48, 32) == struct.pack("<QQQQ", 0, 0, 1, 0),
            "Write and visitor vtables")
    require([(p, k, a, r[2]) for p, k, a, r in serde.rels(86)] ==
            [(24, 1, 0, 6), (32, 1, 0, 5), (40, 1, 0, 29)], "Write fields")
    placements[45] = links[vt+72]
    require("UnitVisitor" in sym(serde, 45) and sorted(placements.values()) == sorted(seeds), "placements")

    # Sections 69 and 73 precede Write in compiler order.
    locations = {}
    for j, suffix, addr in ((69, b"/serde_core/src/de/mod.rs", vt-48),
                            (73, b"/serde_core/src/format.rs", vt-24)):
        (p, k, a, r), = serde.rels(j)
        path = serde.section(r[2])[r[3]+a:].split(b"\0", 1)[0]
        n, l, c = struct.unpack_from("<QII", serde.section(j), 8)
        m, line, column = struct.unpack("<QII", at(addr+8, 16))
        require((p, k, n) == (0, 1, len(path)) and at(links[addr], m).endswith(suffix)
                and path.endswith(b"/src/"+suffix.split(b"/src/")[1]), "Location file")
        require((l, c) == (line, column), "Location line and column")
        locations[j] = dict(address=addr, source=[l, c], target=[line, column], length=m, path=links[addr])

    # Relative table rebuilt from all 18 compiler entries. Its placement
    # is independently determined by the unique set of code-relative words.
    expected = []
    for i, (p, k, a, r) in enumerate(serde.rels(38)):
        require((p, k, r[2]) == (i*4, 2, 36) and p <= a < p+705, "dispatch relocation")
        expected.append(placements[36]+a-p)
    require(serde.section(38) == bytes(72) and len(expected) == 18, "dispatch shape")
    starts = []
    for p in range((-ro) % 4, len(data)-71, 4):
        if struct.unpack_from("<i", data, p)[0]+ro+p == expected[0]:
            blob = b"".join(struct.pack("<i", t-ro-p) for t in expected)
            if blob == data[p:p+72]:
                starts.append(ro+p)
    jump, = starts
    strings = {}
    order = [68, 71, 72, 75, 76, 77, 78, 80, 82, 83, 84, 85, 88]
    pool = b"".join(serde.section(j) for j in order)
    off = literal(pool)
    for j in order:
        strings[j] = off
        off += len(serde.section(j))

    def aligned_literals(sample):
        p = -1
        while (p := data.find(sample, p+1)) >= 0:
            if (ro+p) % len(sample) == 0:
                yield ro+p

    negative, = aligned_literals(b"-inf")
    candidates = {}
    for key, sample in ((79, b"sequence"), (81, b"enum"), (82, b"unit"), (0, b"true")):
        xs = sorted(aligned_literals(sample), key=lambda x: abs(x-negative))
        require(len(xs) > 1 and abs(xs[0]-negative) < abs(xs[1]-negative), "nearest aligned literal")
        candidates[key] = xs
    require(serde.section(79) == b"sequencea string" and serde.section(81) == b"enumunit", "literal groups")

    # Select the bool Display copy using the independent true literal,
    # both Formatter::pad edges and the false literal.
    lib = {}
    witness(runtime, 108)
    unsigned = single(9, sym(runtime, 267))
    numeric = {}
    for j in (267, 271):
        dest = witness(runtime, j)
        slots = sorted([p for p, q in links.items() if q == dest and got <= p < got+len(got_data)],
                       key=lambda p: abs(p-unsigned))
        require(len(slots) == 2 and abs(slots[0]-unsigned) < abs(slots[1]-unsigned),
                "paired integer GOT slots")
        numeric[j] = slots
        lib[sym(runtime, j)] = slots[0]
    require(numeric[267][0] == unsigned, "unsigned slot from bounds check")
    for j in (78, 91, 98, 119, 140, 226, 277, 285):
        addr = witness(runtime, j)
        lib[sym(runtime, j)] = slot(addr)

    def boolean(xs):
        s = method(runtime, 273)
        fields = relocations(runtime, s)
        require([p for p, k, a, n in fields] == [11, 25, 32, 46], "bool fields")
        good = []
        for v in xs:
            b = at(v, s[4])
            truth, pad1, false, pad2 = [v+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, n in fields]
            if truth == candidates[0][0] and pad1 == pad2 == lib[sym(runtime, 78)] and at(false, 5) == b"false":
                if any(q == v and got <= p < got+len(got_data) for p, q in links.items()):
                    good.append(v)
        require(len(good) == 1, "bool GOT copies " + str([hex(v) for v in good]))
        only, = good
        return only

    lib[sym(runtime, 273)] = slot(witness(runtime, 273, boolean))
    lib[sym(serde, 41)] = slot(placements[41])
    template = single(2, next(symbol(runtime, r) for p, k, a, r in runtime.rels(98) if p == 38))
    require(at(template, 2) == b"\xc0\0", "expect_failed formatter")
    symtab = section(b".dynsym")[1]
    names = section(b".dynstr")[1]
    copies = []
    for pos, info, a in struct.iter_unpack("<QQq", section(b".rela.dyn")[1]):
        if (info & 0xffffffff) == 6:
            i, = struct.unpack_from("<I", symtab, (info >> 32)*24)
            if names[i:].split(b"\0", 1)[0] == b"memcpy":
                copies.append(pos)
    lib["memcpy"], = copies

    def resolve(v, t, field, ref):
        p, k, a, n = field
        j = ref[2]
        if k == 9:
            if n == sym(runtime, 271):
                return lib[n], "signed GOT nearest independently anchored unsigned slot"
            return lib[n], "independent method and GOT slot" if n != "memcpy" else "GLOB_DAT"
        require(k == 2 and a == -4, "PC-relative field")
        if j == 38:
            return jump, "complete dispatch table"
        if j == 86:
            return vt, "Write vtable"
        if j in placements:
            return placements[j], "aligned method sequence"
        if j in strings:
            return strings[j], "contiguous literal group"
        if j in locations:
            return locations[j]["address"], "compiler Location group"
        if j in (79, 81):
            require(ref[3] in (0, 4), "merged literal offset")
            return candidates[j+ref[3]//4][0], "nearest aligned pool entry"
        require(j == 57 and ref[4], "template")
        sample = t.section(j)[ref[3]:ref[3]+ref[4]]
        if sample == b"\xc0\0":
            return template, "disjoint expect_failed"
        return literal(sample), "unique formatter template"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    choices = defaultdict(set)
    choices[2].update(v for vs in candidates.values() for v in vs)
    choices[9].update(v for vs in numeric.values() for v in vs)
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
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*10, "source alias counts")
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
    proof = dict(compiler_candidates=aliases, starts=placements, locations=locations,
                 jump=jump, dispatch=expected, literals=strings, aligned_candidates=candidates,
                 negative=negative, methods=lib, vtable=vt, numeric_slots=numeric)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=LOCK,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


def main():
    require(digest((PROJECT / "Cargo.lock").read_bytes()) == LOCK, "Wave 3 matrix")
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
