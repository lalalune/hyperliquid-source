"""Link the JSON error formatters and debug adapters in Linux x86-64 node #115."""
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
PROJECT = HERE.parent / "RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact"
LOCK = "730bd454d76ed4b2447f0951ec37d7aca44f74fdb5926d12f19017b68ef57b1a"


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
        path, = sorted(directory.glob("w7_serde_json_rmp_exact-*."+name+"-*-cgu."+key+".rcgu.o.rcgu.o"))
        return prior["NAME"]["Object"](path.read_bytes())

    units = {key: unit("serde_json", key) for key in ("01", "03", "05", "10")}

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

    cleanup, custom, unexpected, padded, delegated = sorted(seeds)
    parser, error, misc, raw = units.values()
    core = unit("core", "0")
    serde = unit("serde_core", "0")
    zmij = unit("zmij", "0")
    # Each full, disjoint compiler body independently identifies its
    # named fields. Repeated field names must agree across witnesses.
    make = witness(error, 11)
    impl = witness(error, 28)
    debug = witness(error, 31)
    require(aligned(cleanup) == impl and aligned(impl) == debug, "ordered error drops")
    require(single(4, sym(error, 28)) == impl, "make_error drops the implementation")
    number = witness(parser, 9)
    invalid = witness(error, 36, lambda xs: links[single(9, sym(error, 36))])
    other = witness(error, 43, lambda xs: single(4, sym(error, 43)))
    require(aligned(custom) == other and slot(make) == single(9, sym(error, 11)),
            "adjacent custom methods")
    require(slot(unexpected) == single(9, sym(error, 49)) and
            single(2, sym(misc, 18)) == delegated and aligned(padded) == delegated,
            "JsonUnexpected and Display adapters")
    require(method(misc, 18)[4] == 16 and method(raw, 10)[4] == 19 and
            sym(raw, 10).split("17h")[0] == sym(misc, 18).split("17h")[0], "adapter roles")
    raw_number = witness(zmij, 3)
    description = witness(serde, 24)
    write = witness(core, 64)
    panic = witness(core, 79)
    pad = witness(core, 55)
    require(single(9, sym(core, 64)) == slot(write) and single(9, sym(core, 79)) == slot(panic),
            "shared core slots")
    new_slots = {sym(zmij, 3): slot(raw_number), sym(serde, 24): slot(description),
                 sym(core, 55): slot(pad)}
    require("write_to_zmij" in sym(zmij, 3) and "Unexpected" in sym(serde, 24)
            and "Formatter3pad" in sym(core, 55), "helper names")
    # Negative infinity is the other four-byte element of the mergeable
    # null-inf section. Use its nearest aligned null. Unmerged inf and NaN
    # remain contiguous in the input order.
    plain = error.section(116)
    pair = raw.section(38)
    require(plain == b"null" and pair == plain+b"-inf" and
            error.secs[116]["flags"] == raw.secs[38]["flags"] == 18, "four-byte literal pool")
    plus = raw.section(41)
    nan = raw.section(42)
    require(plus == b"inf" and nan == b"NaN" and raw.secs[41]["flags"] == raw.secs[42]["flags"] == 2,
            "non-mergeable literals")
    positive = literal(plus+nan)

    def aligned_literals(sample):
        p = -1
        while (p := data.find(sample, p+1)) >= 0:
            if (ro+p) % 4 == 0:
                yield ro+p

    negative, = aligned_literals(pair[4:])
    nulls = sorted(aligned_literals(plain), key=lambda q: abs(q-negative))
    require(len(nulls) > 1 and abs(nulls[0]-negative) < abs(nulls[1]-negative), "null distance")
    external = {}
    for j, offset, addr in ((38, 4, negative), (41, 0, positive), (42, 0, positive+len(plus))):
        s, = [s for s in raw.syms if s[1] == 1 and s[2] == j and s[3] == offset]
        external[s[0]] = addr
    literals = {}
    for j in (40, 49):
        for _, k, a, r in error.rels(j):
            if k == 2 and r[2] == 53:
                require(a == -4 and r[4] > 0, "format record")
                literals[j] = literal(error.section(53)[r[3]:r[3]+r[4]])
    require(set(literals) == {40, 49}, "both templates")
    # Validate the vtable and Location structures shared with Error::Debug.
    tables = {}
    for _, k, a, r in error.rels(31):
        if k != 2 or r[2] not in (78, 80, 81, 91):
            continue
        j = r[2]
        addr = single(2, symbol(error, r))
        b = error.section(j)
        require(at(addr, len(b)) == b, "shared error data")
        refs = []
        for p, kind, add, f in error.rels(j):
            require((kind, add) == (1, 0) and b[p:p+8] == bytes(8), "data relocation")
            q = links[addr+p]
            if j == 81:
                path = error.section(f[2])[f[3]:].split(b"\0", 1)[0]
                require(at(q, len(path)) == path and b[16:] == struct.pack("<II", 2916, 14),
                        "location")
            else:
                require(q in frames, "vtable target")
            refs.append(dict(offset=p, address=q))
        tables[j] = dict(address=addr, length=len(b), sha256=digest(b), references=refs)
    require([len(tables[j]["references"]) for j in (78, 80, 81, 91)] == [4, 0, 1, 1],
            "checked data roles")

    def resolve(v, t, field, ref):
        p, k, a, n = field
        if k == 9 and n in new_slots:
            return new_slots[n], "unique code match and dynamic slot"
        if k == 2:
            if ref[2] == 53:
                return literals[seeds[v]["section"]], "unique format template"
            if ref[2] == 116:
                return nulls[0], "nearest aligned mergeable pool"
            if n == sym(raw, 10):
                return padded, "adjacent Display methods"
            if n in external:
                return external[n], "compiler literal group"
            require(ref[2] in tables, "known data reference")
        if k == 4 and n == sym(error, 25):
            return cleanup, "preceding Error drop"
        return single(k, n), "disjoint reference"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    choices = defaultdict(set)
    choices[2].update(nulls)
    choices[2].add(delegated)
    choices[4].update(evidence[5]["candidates"])
    choices[9].update(slot(v) for v in evidence[4]["candidates"])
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
                require(str(err) == "compiler relocation", "nonzero source operand")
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
    proof = dict(compiler_candidates=aliases, data=tables, literals=literals,
                 negative=negative, null_candidates=nulls, positive=positive,
                 number=number, invalid=invalid, new_slots=new_slots)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=LOCK,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


def main():
    require(digest((PROJECT / "Cargo.lock").read_bytes()) == LOCK, "Wave 7 serde_json probe")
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
