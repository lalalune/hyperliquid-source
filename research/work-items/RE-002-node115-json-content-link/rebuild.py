"""Link serde private Content and flattened JSON helpers in Linux x86-64 node #115."""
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
LOCK = "40b44e4c85ba6ed86925320d9b29b5e4c6515b9c241044bfd6113e81eca9992d"


def build(base, out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", PROJECT / "Cargo.toml", "--target-dir", out],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "release/deps"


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

    def cgu(name):
        return unit(directory, "json_content_check-*."+name+"-*-cgu.0.rcgu.o.rcgu.o")
    serde, core, runtime, alloc, library = (cgu(n) for n in
        ("serde", "serde_core", "core", "alloc", "json_content_check"))
    units = {"s": serde, "c": core, "r": runtime}

    def method(obj, i):
        xs = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        if obj is runtime and i == 167:
            xs = [s for s in xs if "3impj" in s[0]]
        s, = xs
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

    # Previous packets supply entire externally linked witnesses.
    saved = {}
    def packet(name):
        folder = HERE.parent / ("RE-002-node115-json-"+name+"-link")
        report = json.loads((folder / "linked-comparison.json").read_bytes())
        require(report["target_sha256"] == TARGET, "packet digest")
        return folder, report

    def earlier(name, marker):
        folder, report = packet(name)
        r, = [s for s in report["records"] if marker in s["source_symbol"]]
        v = r["start"]
        code = (folder / "linked-code.bin").read_bytes()[r["offset"]:r["offset"]+r["length"]]
        require(digest(code) == r["sha256"] and len(code) == frames[v]["end"]-v and
                at(v, len(code)) == code, "linked witness "+marker)
        saved[marker] = dict(start=v, packet=name, length=len(code), sha256=digest(code))
        for (p, k, a, n), q in zip(r["fields"], r["bindings"], strict=True):
            require(struct.unpack_from("<i", code, p)[0] == (q if k == 22 else q+a-v-p),
                    "witness reference")
            sites[k, n].append((v, p, q))
        return r

    # The complete ten-FDE chain distinguishes this group from
    # repeated 19-byte adapters and other content specializations.
    order = (("c", 7), ("r", 144), ("s", 3), ("s", 6), ("s", 9),
             ("s", 14), ("s", 17), ("s", 21), ("s", 26), ("s", 28))
    lengths = [method(units[k], j)[4] for k, j in order]
    chains = []
    for start, f in frames.items():
        if f["end"]-start != lengths[0]:
            continue
        cursor = start
        chain = []
        for n in lengths:
            if cursor not in frames or frames[cursor]["end"]-cursor != n:
                break
            chain.append(cursor)
            cursor = aligned(cursor)
        else:
            chains.append(chain)
    chain, = chains
    require(sorted(seeds) == chain and [(r["unit"], r["section"]) for v, r in sorted(seeds.items())]
            == list(order), "compiler sections and FDE lengths")
    starts = {j: v for (k, j), v in zip(order, chain) if k == "s"}
    require("ExpectedInMap" in sym(serde, 26) and "ExpectedInSeq" in sym(serde, 28),
            "map before sequence")

    # Both allocator helpers and the dedicated allocator object are
    # independent of the ten measured sections. The allocation shim
    # is reached through the GOT in both content_clone branches.
    helpers = {}
    for j in (45, 54, 67, 90, 177):
        helpers[sym(runtime, j)] = slot(witness(runtime, j))
    handle = witness(alloc, 21)
    allocation = witness(alloc, 19, lambda xs: next(v for v in xs if frames[v]["end"] == handle))
    helpers[sym(alloc, 19)] = slot(allocation)
    helpers[sym(alloc, 21)] = slot(handle)
    helpers[sym(library, 3)] = slot(witness(library, 3))
    earlier("ordered-value", "Value$GT$11deserialize")
    earlier("error-adapters", "6custom")
    integer = witness(runtime, 167)
    number = single(9, sym(runtime, 167))
    numbers = sorted(p for p, v in links.items() if v == integer and got <= p < got+len(got_data))
    require(len(numbers) == 2 and number in numbers, "integer formatting aliases")
    clone = slot(starts[21])
    require(sum(k == 9 and n == sym(library, 3) for p, k, a, n in
                relocations(serde, method(serde, 21))) == 2, "two allocator references")

    # Copy and comparison have named external dynamic relocations.
    names = section(b".dynstr")[1]
    symbols = section(b".dynsym")[1]
    imports = {}
    for p, info, a in struct.iter_unpack("<QQq", section(b".rela.dyn")[1]):
        if (info & 0xffffffff) == 6:
            i, = struct.unpack_from("<I", symbols, (info >> 32)*24)
            name = names[i:].split(b"\0", 1)[0]
            if name in (b"memcpy", b"bcmp"):
                require(name.decode() not in imports, "single import")
                imports[name.decode()] = p
    require(len(imports) == 2, "named imports")

    # Reconstruct every code-relative jump table entry. The three
    # tables occupy consecutive storage before the sequence literal.
    tables = {}
    for j, body, count in ((11, 9, 21), (19, 17, 4), (23, 21, 22)):
        targets = []
        for i, (p, k, a, r) in enumerate(serde.rels(j)):
            dest = starts[body]+a-p
            require((p, k, r[2]) == (4*i, 2, body) and
                    starts[body] <= dest < frames[starts[body]]["end"], "jump label")
            targets.append(dest)
        require(serde.section(j) == bytes(count*4) and len(targets) == count, "table extent")
        hits = []
        for p in range((-ro) % 4, len(data)-count*4+1, 4):
            if struct.unpack_from("<i", data, p)[0]+ro+p == targets[0]:
                blob = b"".join(struct.pack("<i", x-ro-p) for x in targets)
                if blob == data[p:p+len(blob)]:
                    hits.append(ro+p)
        address, = hits
        tables[j] = dict(address=address, labels=targets)
    strings = {}
    for j in (30, 31, 32):
        for s in serde.syms:
            if s[2] == j and (s[4] or s[1] == 3):
                sample = serde.section(j)[s[3]:s[3]+s[4]] if s[4] else serde.section(j)
                p = data.find(sample)
                require(p >= 0 and data.find(sample, p+1) == -1, "unique expected-length text")
                strings[symbol(serde, s)] = ro+p
    require(len(strings) == 4 and tables[11]["address"]+84 == tables[19]["address"] and
            tables[19]["address"]+16 == tables[23]["address"] and
            tables[23]["address"]+88 in strings.values(), "data ordering")

    def resolve(v, t, field, ref):
        p, k, a, n = field
        j = ref[2]
        require(k in (2, 4, 9) and a == -4, "signed PC-relative field")
        if k == 2:
            if j in tables:
                return tables[j]["address"], "complete jump table"
            return strings[n], "unique length text"
        if k == 4 and j in starts:
            return starts[j], "content drop sequence"
        if k == 9:
            if n in helpers:
                return helpers[n], "complete disjoint helper and GOT"
            if n in imports:
                return imports[n], "GLOB_DAT"
            if n == sym(serde, 21):
                return clone, "content_clone self-reference"
        require(sites[k, n], "missing "+n)
        return single(k, n), "disjoint compiler reference"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    choices = defaultdict(set)
    choices[9].update(numbers)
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
                                method="unique ten-FDE sequence",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=saved, starts=chain, dispatch=tables,
                 helpers=helpers, imports=imports, numbers=numbers, clone=clone, strings=strings)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=LOCK,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


def main():
    require(digest((PROJECT / "Cargo.lock").read_bytes()) == LOCK, "content probe")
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
