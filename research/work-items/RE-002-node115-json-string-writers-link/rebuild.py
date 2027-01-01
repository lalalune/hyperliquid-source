"""Link serde_json escaped string writers in Linux x86-64 node #115."""
import argparse
import bisect
import re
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
CENSUS = "RE-005-node115-wave20-serde-json-b-census"
LOCK = "686293e8b0f462122ffcc2a4ea90d6411f7555b7bda1874997776ee1847afc75"


def build(base, out):
    project = base / CENSUS / "harness"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", "x86_64-unknown-linux-gnu", "--manifest-path", project / "Cargo.toml",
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

    library = unit(directory, "hl_node115_sjb_bin-*.hl_node115_sjb_bin.*-cgu.02.rcgu.o")
    tables = unit(directory, "hl_node115_sjb_bin-*.serde_json-*-cgu.07.rcgu.o.rcgu.o")
    units = {"02": library}

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i and
              (i != 14299 or s[0] == obj.rels(14295)[0][3][0])]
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


    def prior_data(key, sha, sha_code):
        root = base / ("RE-002-node115-"+key)
        info, code = (root / "census.json").read_bytes(), (root / "bodies.bin").read_bytes()
        require(digest(info) == sha and digest(code) == sha_code, key)
        saved[key] = (sha, sha_code)
        return json.loads(info), code

    saved = {}
    meta, concrete = prior_data("concrete-crates-wave17-census",
                               "09ce1577216faf973340848ff1969ed80f149d708b9d63e7ed58b7f9888189a9",
                               "ccaeea5160e84c1523a59aef7c8f655d1e40a549b8690da4193f4c4884fb540c")
    old = {r["start"]: r for r in meta["windows"]}
    meta, early = prior_data("thinlto-wave4-census",
                             "e10d28380eb8adb98bd7f5b9acea5d0927ba357445c71b61eba431e7995c7ba4",
                             "2c1b3154a658b8c0714ff25b8cdcb61c2d884e5d325396919cedf9dbd2924b16")
    other = {r["start"]: r for r in meta["records"]}
    source = method(library, 14299)
    require(len(seeds) == 10 and sum(r["length"] == 552 for r in seeds.values()) == 6, "writer groups")
    for v, seed in seeds.items():
        s = method(library, seed["section"])
        if seed["length"] == 552:
            r = old[v]
            code, i, key = concrete, r["source_body_offset"], "type"
            require(seed["id"] == r["id"], "Wave 17 ID")
        else:
            r = other[v]
            code, i, key = early, r["source_offset"], "kind"
            require(seed["id"] == "node115-w4-thinlto-vendored-crates-"+format(v, "x"), "Wave 4 ID")
        require(r["end"]-v == s[4] and code[i:i+s[4]] == library.symbol_bytes(s)
                and [(x["offset"], x[key], x["addend"]) for x in r["relocations"]] ==
                [(p, k, a) for p, k, a, n in relocations(library, s)], "prior compiler evidence")

    # Resolve both constant slots from adjacent complete compiler data
    # objects, retaining the separate slot and data addresses.
    esc, = [s for s in tables.syms if s[2] and s[4] == 256 and "3ser6ESCAPE" in s[0]]
    digits, = [s for s in tables.syms if s[2] and s[4] == 16 and "10HEX_DIGITS" in s[0]]
    block = tables.symbol_bytes(esc)+tables.symbol_bytes(digits)
    require(len(block) == 272 and data.count(block) == 1 and block[256:] == b"0123456789abcdef",
            "paired escaping tables")
    start = ro+data.index(block)
    table_slots = {esc[0]: slot(start), digits[0]: slot(start+256)}
    require(table_slots[digits[0]] == table_slots[esc[0]]+8, "adjacent GOT entries")
    for i in range(len(block)):
        test = bytearray(block)
        test[i] ^= 1
        require(test != at(start, len(block)), "table corruption")
    dynsym, dynstr = (section(x)[1] for x in (b".dynsym", b".dynstr"))
    copies = []
    for loc, info, ad in struct.iter_unpack("<QQq", section(b".rela.dyn")[1]):
        if (info & 0xffffffff) == 6 and not ad and got <= loc < got+len(got_data):
            i, = struct.unpack_from("<I", dynsym, (info >> 32)*24)
            if dynstr[i:].split(b"\0", 1)[0] == b"memcpy":
                copies.append(loc)
    memcpy, = copies

    # Include every same-size reserve helper in the earlier independent
    # collection placement. Recover its address from the existing ID.
    helpers = base / "RE-002-node115-sort-reverse-link"
    helper_log = (helpers / "linked-comparison.json").read_bytes()
    helper_code = (helpers / "linked-code.bin").read_bytes()
    require(digest(helper_log) == "699c0ed6ea106af21ce44a4e4443af048fc151647d97914fe4c481d0ee2f73a1"
            and digest(helper_code) == "e7924cb6c81f438c09550fff3e2aa2b10900c26d7186162ac3900592c6d6d8ca",
            "collection helper evidence")
    reserves = {}
    reserve_name, = {n for p, k, a, n in relocations(library, source) if k == 4}
    require("do_reserve_and_handle" in reserve_name, "reserve role")
    for row in json.loads(helper_log)["records"]:
        if row["source_symbol"].split("17h")[0] != reserve_name.split("17h")[0]:
            continue
        v, i = int(row["id"].rsplit("-", 1)[1], 16), row["offset"]
        b = helper_code[i:i+row["length"]]
        require(len(b) == 142 == frames[v]["end"]-v and digest(b) == row["sha256"]
                and b == at(v, len(b)), "prior reserve helper")
        reserves[v] = row["sha256"]
    require(len(reserves) == 34, "reserve aliases")

    # Scan external direct calls only. Raw E8 bytes are a filter, then
    # decode the neighboring calls from their complete FDE boundaries.
    ordered, calls = sorted(frames), []
    regions = zip([ordered[0]]+[frames[v]["end"] for v in sorted(seeds)],
                  sorted(seeds)+[max(f["end"] for f in frames.values())], strict=True)
    for lo, hi in regions:
        text = at(lo, hi-lo)
        for m in re.finditer(b"\xe8", text):
            if m.end()+4 > len(text):
                continue
            q = lo+m.end()+4+struct.unpack_from("<i", text, m.end())[0]
            if q not in reserves:
                continue
            pc = lo+m.start()
            v = ordered[bisect.bisect_right(ordered, pc)-1]
            if pc+5 <= frames[v]["end"]:
                calls.append((pc, v, q))

    def confirm(site):
        pc, v, q = site
        b = at(v, frames[v]["end"]-v)
        ins = {i.address: i for i in prior["MD"].disasm(b, v)}
        op = ins[pc]
        require(op.mnemonic == "call" and op.operands[0].imm == q, "direct reserve call")
        evidence.append(dict(start=v, pc=pc, length=len(b), destination=q, credited=False, sha256=digest(b)))
        return q

    placement = {}
    contents = sorted(v for v, row in seeds.items() if row["length"] == 552)
    calls.sort()
    for v in sorted(seeds):
        i = bisect.bisect_left(calls, (v,))
        before, after = calls[i-1:i+1]
        helper = confirm(before)
        require(helper == confirm(after) and v-(1 << 20) < before[0] < v < after[0] < v+(1 << 20),
                "flanking reserve destinations")
        t, = [t for t in contents if v <= t < v+1024]
        placement[v] = dict(reserve=helper, contents=t, call_sites=[before, after])
    require(all(p["reserve"] == placement[p["contents"]]["reserve"] for p in placement.values()),
            "writer and callee agree")
    require(len({r["reserve"] for r in placement.values()}) == 6, "six distinct reserve copies")

    def resolve(v, obj, field, r):
        p, k, a, n = field
        if k == 9 and n == "memcpy":
            return memcpy, "GLOB_DAT"
        if k == 9 and n in table_slots:
            return table_slots[n], "adjacent tables and GOT"
        if k == 4 and n == reserve_name:
            return placement[v]["reserve"], "flanking reserve calls"
        require(k == 4 and n == source[0], "writer callee")
        return placement[v]["contents"], "matching string contents"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = {4: set(reserves) | set(contents), 9: {memcpy, *table_slots.values()}}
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
    require([len(aliases[v]) for v in sorted(seeds)] == [2]*10 and
            all(x["same_fields"] for a in aliases.values() for x in a), "source alias counts")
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
                                method="Wave 4 and Wave 17 string writers",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=saved, placements=placement, reserves=reserves,
                 table_start=start, table_length=len(block), table_sha256=digest(block), tables=table_slots,
                 table_corruptions=len(block), memcpy=memcpy, direct_candidates=len(calls))
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=LOCK,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses=evidence, aliases={},
                  placement_evidence=proof)
    return {"source-tables.bin": block, "source-code.bin": sources, "linked-code.bin": linked,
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
    require(digest((base / CENSUS / "harness/Cargo.lock").read_bytes()) == LOCK, "Wave 20 lock")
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
