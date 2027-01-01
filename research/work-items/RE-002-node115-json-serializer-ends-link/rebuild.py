"""Link serde_json pretty-printed struct endings in Linux x86-64 node #115."""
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
CENSUS = "RE-002-node115-rmp-serde-json-monomorph-census"
LOCK = "33242a1efdbc5f1aeb6031f04ef29de7d65bde3d3a08d8165f99703d75639811"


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

    library = unit(directory, "hl_node115_rmp_json_bin-*.hl_node115_rmp_json_lib-*-cgu.01.rcgu.o.rcgu.o")
    runtime = unit(directory, "hl_node115_rmp_json_bin-*.core-*-cgu.0.rcgu.o.rcgu.o")
    units = {"lib": library}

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


    census = base / CENSUS
    snapshot = (census / "census.json").read_bytes()
    bodies = (census / "bodies.bin").read_bytes()
    saved = dict(census_sha256=digest(snapshot), bodies_sha256=digest(bodies))
    require(saved["census_sha256"] == "07022372d7230b3b163819fb3386bcd938472b14fb7915394865b8b848f5a987" and
            saved["bodies_sha256"] == "b3a97a0f77a8103d15e5209fb5cf58b43e99dd4f6e7b1493bf7c5cdc12d3fd67",
            "Wave 13 inputs")
    source = method(library, 2860)
    original = library.symbol_bytes(source)
    historical = {r["start"]: r for r in json.loads(snapshot)["windows"]
                  if r["source_body_sha256"] == digest(original)}
    require(len(seeds) == 23 and historical.keys() == seeds.keys(), "Wave 13 alias group")
    for v, row in historical.items():
        i = row["source_body_offset"]
        require(row["id"] == seeds[v]["id"] and row["source_symbol"] == source[0].split(".llvm.")[0]
                and bodies[i:i+len(original)] == original and row["source_body_len"] == len(original)
                and [(x["offset"], x["type"], x["addend"]) for x in row["relocations"]] ==
                [(p, k, a) for p, k, a, n in relocations(library, source)], "prior compiler evidence")

    # Resolve both arithmetic panics from their own message, complete libcore
    # function and GOT entry. They share one panic_fmt slot.
    panics = {}
    for j in (113, 123):
        s = method(runtime, j)
        raw = runtime.symbol_bytes(s)
        fields = relocations(runtime, s)
        message = runtime.section(runtime.rels(j)[0][3][2])
        require([(p, k, a) for p, k, a, n in fields] == [(10, 2, -4), (21, 9, -4)], "panic fields")
        options = []
        for v in by_size[len(raw)]:
            b = at(v, len(raw))
            msg = v+14+struct.unpack_from("<i", b, 10)[0]
            if ro <= msg < ro+len(data) and at(msg, len(message)) == message:
                call = v+25+struct.unpack_from("<i", b, 21)[0]
                if link(v, raw, fields, [msg, call]) == b:
                    options.append((v, msg, call))
        (v, msg, call), = options
        evidence.append(dict(start=v, source_symbol=s[0], length=len(raw), source_sha256=digest(raw),
                             fields=fields, bindings=[msg, call], credited=False, sha256=digest(at(v, len(raw)))))
        panics[j] = slot(v)
    require(evidence[0]["bindings"][1] == evidence[1]["bindings"][1], "panic_fmt slot")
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

    # Decode the compiler's end_object, end_array and begin_object locations.
    # Match line, column and vendor suffix without requiring a local Cargo path.
    suffix = b"/z_vendor/serde_json/src/ser.rs"
    stop = ro+data.index(suffix)+len(suffix)
    require(data.count(suffix) == 1, "unique vendor path")
    descriptors = {}
    for j in (3103, 3106, 3108):
        (p, k, a, r), = library.rels(j)
        path = library.section(r[2])[r[3]+a:].split(b"\0", 1)[0]
        n, line, col = struct.unpack_from("<QII", library.section(j), 8)
        require((p, k, n, col) == (0, 1, len(path), 9)
                and path.endswith(b"/serde_json-1.0.154/src/ser.rs"), "ser.rs Location")
        descriptors[line] = set()
        for loc, ptr in links.items():
            if not stop-4096 <= ptr <= stop-len(suffix):
                continue
            length, l, c = struct.unpack("<QII", at(loc+8, 16))
            if (l, c) == (line, col) and ptr+length == stop and at(ptr, length).endswith(suffix):
                descriptors[line].add(loc)
    end, array, begin = (descriptors[x] for x in (2032, 1979, 2022))
    companion = {b: p for b in begin for p in end if b == p+24 or (b == p+48 and p+24 in array)}
    require(len(end) == 30 and len(begin) == 29 and len(companion) == 28, "descriptor families")

    # Find independent callers in .text, skipping the entire measured set.
    # Raw opcode filtering just narrows the search. Decode selected sites
    # from an authenticated FDE start and verify the destinations.
    ordered = sorted(frames)
    calls, places = [], []
    regions = zip([ordered[0]]+[frames[v]["end"] for v in sorted(seeds)],
                  sorted(seeds)+[max(f["end"] for f in frames.values())], strict=True)
    for lo, hi in regions:
        text = at(lo, hi-lo)
        for m in re.finditer(rb"\xe8|\x48\x8d\x3d", text):
            if m.end()+4 > len(text):
                continue
            q = lo+m.end()+4+struct.unpack_from("<i", text, m.end())[0]
            direct = m[0] == b"\xe8"
            if q not in (reserves if direct else begin):
                continue
            pc = lo+m.start()
            v = ordered[bisect.bisect_right(ordered, pc)-1]
            if pc+len(m[0])+4 <= frames[v]["end"]:
                (calls if direct else places).append((pc, v, q))

    def confirm(site, direct):
        pc, v, q = site
        b = at(v, frames[v]["end"]-v)
        ins = {i.address: i for i in prior["MD"].disasm(b, v)}
        op = ins[pc]
        if direct:
            require(op.mnemonic == "call" and op.operands[0].imm == q, "direct reserve call")
        else:
            require(op.mnemonic == "lea" and op.op_str.startswith("rdi, [rip")
                    and op.address+op.size+op.disp == q, "begin_object Location")
            panic = ins[pc+op.size]
            require(panic.bytes[:2] == b"\xff\x15" and panic.address+panic.size+panic.disp == panics[113],
                    "begin_object addition overflow")
        evidence.append(dict(start=v, pc=pc, length=len(b), destination=q, credited=False, sha256=digest(b)))
        return q

    placement = {}
    calls.sort()
    places.sort()
    for v in sorted(seeds):
        i = bisect.bisect_left(calls, (v,))
        before, after = calls[i-1:i+1]
        helper = confirm(before, True)
        require(helper == confirm(after, True) and v-32768 < before[0] < v < after[0] < v+32768,
                "flanking reserve destinations")
        anchor = places[bisect.bisect_left(places, (v,))-1]
        start = confirm(anchor, False)
        require(0 < v-anchor[0] < 1 << 20 and start in companion, "preceding begin_object")
        placement[v] = dict(reserve=helper, begin=start, end=companion[start],
                            call_sites=[before, after], begin_site=anchor)
    require([p["end"] for p in placement.values()] == sorted({p["end"] for p in placement.values()}),
            "distinct source locations in code order")

    def resolve(v, obj, field, r):
        p, k, a, n = field
        if k == 9 and n == "memcpy":
            return memcpy, "GLOB_DAT"
        if k == 9 and n == method(runtime, 123)[0]:
            return panics[123], "panic_const_sub_overflow"
        if k == 4 and n == reserve_name:
            return placement[v]["reserve"], "flanking direct reserve calls"
        require(k == 2 and r[2] == 3103, "end_object reference")
        return placement[v]["end"], "begin_object companion Location"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = {4: set(reserves), 2: set(end), 9: {memcpy, *panics.values()}}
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
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*23, "source alias counts")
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
                                method="Wave 13 SerializeStruct::end",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=saved, placements=placement, panics=panics,
                 descriptors={k: sorted(v) for k, v in descriptors.items()}, reserves=reserves, memcpy=memcpy,
                 direct_candidates=len(calls), begin_candidates=len(places))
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
    require(digest((base / CENSUS / "harness/Cargo.lock").read_bytes()) == LOCK, "Wave 13 lock")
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
