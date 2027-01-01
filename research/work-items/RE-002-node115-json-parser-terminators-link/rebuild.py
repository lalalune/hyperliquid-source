"""Link serde_json integer skipping and collection termination in Linux x86-64 node #115."""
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
        path, = root.glob(pattern)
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
    wave20 = base / "RE-005-node115-wave20-serde-json-a-census"
    manifest = (wave20 / "windows.json").read_bytes()
    extra = (wave20 / "bodies.bin").read_bytes()
    saved.update(w20_windows=digest(manifest), w20_bodies=digest(extra))
    require(saved["w20_windows"] == "0482c6670754d1b89682e7799ea31470248007445e75c71771612a73d467a740" and
            saved["w20_bodies"] == "9936c861aff993bf39954d32aed1bc117733de3535cc8cf446b6915e3684424e",
            "Wave 20 inputs")
    old = {row["id"]: row for row in json.loads(snapshot)["windows"]}
    second = json.loads(manifest)
    recent = {row["id"]: row for row in second["windows"]}
    require(len(seeds) == 18 and sum(row["id"] in old for row in seeds.values()) == 16, "prior IDs")
    for v, seed in seeds.items():
        key = seed["id"]
        if key in old:
            row = old[key]
            source, i = bodies, row["source_body_offset"]
            original = [(x["offset"], x["type"], x["addend"]) for x in row["relocations"]]
        else:
            row = recent[key]
            source, i = extra, row["source"]["offset"]
            fields = second
            for x in row["relocations"]["pointer"]:
                fields = fields[x]
            original = [(x["offset"], x["kind"], x["addend"]) for x in fields]
        s = method(library, seed["section"])
        require((row["start"], row["end"]) == (v, v+s[4]) and
                source[i:i+s[4]] == library.symbol_bytes(s) and
                original == [(p, k, a) for p, k, a, n in relocations(library, s)], "earlier compiler input")

    def witness(j, v):
        s = method(library, j)
        source = library.symbol_bytes(s)
        require(v in by_size[len(source)], "witness extent")
        raw = at(v, len(source))
        fields = relocations(library, s)
        slots = [v+p-a+struct.unpack_from("<i", raw, p)[0] for p, k, a, n in fields]
        require(link(v, source, fields, slots) == raw, "complete disjoint witness")
        evidence.append(dict(start=v, source_symbol=s[0], length=len(source), source_sha256=digest(source),
                             fields=fields, bindings=slots, credited=False, sha256=digest(raw)))
        return {f[0]: q for f, q in zip(fields, slots, strict=True)}

    # 1.0.152 emits read.rs line 570 at the shared input cursor increment.
    (p, k, a, ref), = library.rels(3086)
    path = library.section(ref[2])[ref[3]+a:].split(b"\0", 1)[0]
    n, line, col = struct.unpack_from("<QII", library.section(3086), 8)
    require((p, k, n, line, col) == (0, 1, len(path), 570, 9)
            and path.endswith(b"/serde_json-1.0.152/src/read.rs"), "input cursor Location")
    starts = sorted(v for v, row in seeds.items() if row["length"] == 586)
    require(len(starts) == 6, "integer sites")
    placement = {}
    for start in starts:
        # parse_exponent follows ignore_integer. parse_number independently
        # calls it twice and supplies both error destinations. A further
        # peek_invalid_type call corroborates each direct destination.
        exponent = (frames[start]["end"]+15) & ~15
        exp = witness(1096, exponent)
        (number,) = [v for v in by_size[834] if start-2048 < v < start]
        parse = witness(1062, number)
        (invalid,) = [v for v in by_size[775] if start < v < start+4096]
        peek = witness(1118, invalid)
        require(parse[69] == parse[402] == exponent and
                parse[678] == peek[743] and parse[776] == peek[561] == exp[510] == exp[551],
                "converging parser references")
        look, error = peek[743], peek[561]
        require(look in by_size[102] and error in by_size[71], "external error extents")
        loc = exp[638]
        length, l, c = struct.unpack("<QII", at(loc+8, 16))
        require((line, col) == (l, c) and at(links[loc], length).endswith(b"/z_vendor/serde_json/src/read.rs")
                and exp[631] == exp[644] == parse[817] and exp[644] in links, "shared reader overflow")
        placement[start] = dict(peek=look, error=error, location=loc, add=exp[644], number=number,
                                exponent=exponent, invalid=invalid)

    # A second reader specialization shares compiler bytes. Use external
    # callers that invoke both terminators as well as their own peek_error.
    callers = []
    def corroborate(v, maps, seqs, peek, other):
        raw = at(v, frames[v]["end"]-v)
        calls = [(i.address, i.operands[0].imm) for i in prior["MD"].disasm(raw, v)
                 if i.mnemonic == "call" and i.bytes[0] == 0xe8]
        dest = {t for pc, t in calls}
        require({maps, seqs, peek} <= dest and other not in dest, "reader specialization")
        callers.append(dict(start=v, length=len(raw), credited=False, sha256=digest(raw),
                            sites=[(pc, t) for pc, t in calls if t in (maps, seqs, peek)]))

    for start in starts:
        group = sorted(v for v in seeds if start < v < start+8192)
        if not group:
            continue
        row = placement[start]
        if len(group) == 2:
            for v in group:
                placement[v] = row
            continue
        require([seeds[v]["length"] for v in group] == [179, 179, 256, 256], "paired terminators")
        m1, m2, s1, s2 = group
        number = max(v for v in by_size[834] if v < row["number"])
        require(0 < row["number"]-number < 1024, "second parse_number")
        parse = witness(1062, number)
        exp = witness(1094, parse[69])
        require(parse[69] == parse[402] != row["exponent"] and
                parse[776] == exp[510] == exp[551] != row["error"] and parse[678] != row["peek"] and
                exp[638] == row["location"] and exp[644] == row["add"] and parse[678] in by_size[102],
                "second reader")
        placement[m1] = placement[s1] = row
        placement[m2] = placement[s2] = dict(peek=parse[678], error=parse[776], location=exp[638],
                                             add=exp[644], number=number, exponent=parse[69])
        corroborate(0x1d786d0, m1, s1, row["peek"], parse[678])
        for v in (0x2631fc0, 0x26f8c40):
            corroborate(v, m2, s2, parse[678], row["peek"])
    require(len(callers) == 3 and seeds.keys() == placement.keys(), "reader groups")

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        item = placement[v]
        if k == 9 and "panic_const_add_overflow" in n:
            return item["add"], "parser arithmetic overflow"
        if k == 2 and ref[2] == 3086:
            return item["location"], "reader increment"
        if k == 4 and ref[2] in (1013, 1016):
            require((ref[2] == 1016) == ("invalid" in item), "reader choice")
            return item["peek"], "peek_error call"
        require(k == 4 and ref[2] == 1188, "error role")
        return item["error"], "error call"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = {4: {r[k] for r in placement.values() for k in ("peek", "error")},
               2: {r["location"] for r in placement.values()}, 9: {r["add"] for r in placement.values()}}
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
    require([len(aliases[v]) for v in sorted(seeds)] == [2]*18, "source alias counts")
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
                                method="Wave 13 and Wave 20 reader sites",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=saved, placements=placement, disjoint_callers=callers)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=LOCK,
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
