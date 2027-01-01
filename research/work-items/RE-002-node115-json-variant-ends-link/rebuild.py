"""Link serde_json compact and pretty-printed struct variant endings in Linux x86-64 node #115."""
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

    runtime = unit(directory, "hl_node115_sjb_bin-*.core-*-cgu.0.rcgu.o.rcgu.o")
    units = {}
    paths = sorted(directory.glob("hl_node115_sjb_bin-*.hl_node115_sjb_bin.*-cgu.*.rcgu.o"))
    require(len(paths) == 16, "Wave 20 codegen units")
    for path in paths:
        key = path.name.split("-cgu.")[1][:2]
        blob = path.read_bytes()
        if b"SerializeStructVariant$GT$3end" in blob:
            units[key] = prior["NAME"]["Object"](blob)
    library = units["05"]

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
    snapshot = (census / "windows.json").read_bytes()
    bodies = (census / "bodies.bin").read_bytes()
    saved = dict(census_sha256=digest(snapshot), bodies_sha256=digest(bodies))
    require(saved["census_sha256"] == "af56dd62f2003662a126b555f2cd4a7e2d96fdf715f3d3552f09c1de4f6d903f" and
            saved["bodies_sha256"] == "5d6ee26e1680d616f9b84373b1e68d5e0b8159f8ccd1a3651ae61b335d58b5d0",
            "Wave 20 inputs")
    source = method(library, 2719)
    raw_census = json.loads(snapshot)
    historical = {r["start"]: r for r in raw_census["windows"]
                  if r["source"]["body_sha256"] in {x["source"]["body_sha256"] for x in seeds.values()}}
    require(len(seeds) == 17 and historical.keys() == seeds.keys(), "Wave 20 alias group")
    for v, row in historical.items():
        i = row["source"]["offset"]
        s = method(library, seeds[v]["section"])
        original = library.symbol_bytes(s)
        collection, j = row["relocations"]["pointer"]
        require(row["id"] == seeds[v]["id"] and "SerializeStructVariant$GT$3end" in s[0]
                and bodies[i:i+len(original)] == original and row["end"]-v == len(original)
                and [(x["offset"], x["kind"], x["addend"]) for x in raw_census[collection][j]] ==
                [(p, k, a) for p, k, a, n in relocations(library, s)], "prior compiler evidence")

    # Resolve both arithmetic panics from their own message, complete libcore
    # function and GOT entry. They share one panic_fmt slot.
    panics = {}
    for j in (103, 113):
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
    panic = method(runtime, 82)
    panic_raw = runtime.symbol_bytes(panic)
    fields = relocations(runtime, panic)
    panic_fmt = evidence[0]["bindings"][1]
    require(len(fields) == 1 and fields[0][3] == evidence[0]["fields"][1][3], "panic call")
    panic_va, = [v for v in by_size[len(panic_raw)]
                 if link(v, panic_raw, fields, [panic_fmt]) == at(v, len(panic_raw))]
    panics[82] = slot(panic_va)
    evidence.append(dict(start=panic_va, source_symbol=panic[0], length=len(panic_raw),
                         source_sha256=digest(panic_raw), fields=fields, bindings=[panic_fmt],
                         credited=False, sha256=digest(at(panic_va, len(panic_raw)))))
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

    # Decode the compiler's end_object and both variant locations.
    # Match line, column and vendor suffix without requiring a local Cargo path.
    suffix = b"/z_vendor/serde_json/src/ser.rs"
    stop = ro+data.index(suffix)+len(suffix)
    require(data.count(suffix) == 1, "unique vendor path")
    descriptors = {}
    for j in (3297, 3470, 3472):
        (p, k, a, r), = library.rels(j)
        path = library.section(r[2])[r[3]+a:].split(b"\0", 1)[0]
        n, line, col = struct.unpack_from("<QII", library.section(j), 8)
        require((p, k, n, col) == (0, 1, len(path), 9 if j == 3297 else 42)
                and path.endswith(b"/serde_json-1.0.154/src/ser.rs"), "ser.rs Location")
        descriptors[line] = set()
        for loc, ptr in links.items():
            if not stop-4096 <= ptr <= stop-len(suffix):
                continue
            length, l, c = struct.unpack("<QII", at(loc+8, 16))
            if (l, c) == (line, col) and ptr+length == stop and at(ptr, length).endswith(suffix):
                descriptors[line].add(loc)
    end, field, variant = (descriptors[x] for x in (2032, 747, 768))
    require([len(s) for s in [end, field, variant]] == [30, 14, 13], "descriptor families")
    require(all(p-24 in field for p in variant), "variant companion Locations")
    message = library.section(3290)
    messages = {ro+m.start() for m in re.finditer(re.escape(message), data)}
    require(len(message) == 40 and len(messages) == 151, "unreachable message")

    # Find independent callers in .text, skipping the entire measured set.
    # Raw opcode filtering just narrows the search. Decode selected sites
    # from an authenticated FDE start and verify the destinations.
    ordered = sorted(frames)
    calls, places = [], []
    regions = zip([ordered[0]]+[frames[v]["end"] for v in sorted(seeds)],
                  sorted(seeds)+[max(f["end"] for f in frames.values())], strict=True)
    for lo, hi in regions:
        text = at(lo, hi-lo)
        for m in re.finditer(rb"\xe8|\x48\x8d\x15", text):
            if m.end()+4 > len(text):
                continue
            q = lo+m.end()+4+struct.unpack_from("<i", text, m.end())[0]
            direct = m[0] == b"\xe8"
            if q not in (reserves if direct else field):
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
            require(op.mnemonic == "lea" and op.op_str.startswith("rdx, [rip")
                    and op.address+op.size+op.disp == q, "serialize_field Location")
            msg, count, call = ins[pc-7], ins[pc+7], ins[pc+12]
            addr = msg.address+msg.size+msg.disp
            require(msg.mnemonic == "lea" and msg.op_str.startswith("rdi, [rip") and addr in messages
                    and count.mnemonic == "mov" and count.op_str == "esi, 0x28"
                    and call.bytes[:2] == b"\xff\x15" and call.address+call.size+call.disp == panics[82],
                    "serialize_field unreachable branch")
        evidence.append(dict(start=v, pc=pc, length=len(b), destination=q, credited=False, sha256=digest(b)))
        return q if direct else (q, addr)

    placement = {}
    calls.sort()
    places.sort()
    for v, seed in sorted(seeds.items()):
        i = bisect.bisect_left(calls, (v,))
        before, after = calls[i-1:i+1]
        helper = confirm(before, True)
        require(helper == confirm(after, True) and v-(1 << 21) < before[0] < v < after[0] < v+(1 << 21),
                "flanking reserve destinations")
        anchor = places[bisect.bisect_left(places, (v,))-1]
        loc, msg = confirm(anchor, False)
        require(0 < v-anchor[0] < 8192 and loc+24 in variant, "preceding serialize_field")
        finish = None
        if seed["length"] == 631:
            finish = max(x for x in end if x < loc)
            require(loc-finish < 4096, "preceding end_object")
        placement[v] = dict(reserve=helper, field=loc, variant=loc+24, message=msg, end=finish,
                            call_sites=[before, after], field_site=anchor)
    locations = [p["variant"] for p in placement.values()]
    require(locations == sorted(locations) and len(set(locations)) == 12, "locations in code order")

    def resolve(v, obj, field, r):
        p, k, a, n = field
        if k == 9 and n == "memcpy":
            return memcpy, "GLOB_DAT"
        if k == 9 and n == method(runtime, 113)[0]:
            return panics[113], "panic_const_sub_overflow"
        if k == 9 and n == method(runtime, 82)[0]:
            return panics[82], "panic"
        if k == 4 and n == reserve_name:
            return placement[v]["reserve"], "flanking direct reserve calls"
        require(k == 2 and r[2] in (3290, 3472, 3297), "variant data")
        role = {3290: "message", 3472: "variant", 3297: "end"}[r[2]]
        return placement[v][role], role

    def roles(obj, s):
        result = []
        for p, k, a, r in obj.rels(s[2]):
            n = symbol(obj, r)
            if k == 2:
                payload = obj.section(r[2])[r[3]:]
                if payload == message:
                    n = "unreachable"
                else:
                    (offset, kind, add, ref), = obj.rels(r[2])
                    filename = obj.section(ref[2])[ref[3]+add:].split(b"\0", 1)[0]
                    require((offset, kind) == (0, 1) and filename.endswith(b"/serde_json-1.0.154/src/ser.rs"),
                            "alternate compiler Location")
                    n = struct.unpack_from("<II", payload, 16)
            result.append((p, k, a, n))
        return result

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = {4: set(reserves), 2: end | variant | messages, 9: {memcpy, *panics.values()}}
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
                    require(roles(o, candidate) == roles(t, s), "alternate compiler symbol roles")
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           same_fields=relocations(o, candidate) == fields))
    require([len(aliases[v]) for v in sorted(seeds)] == [5]*17, "source alias counts")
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
                                method="Wave 20 SerializeStructVariant::end",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=saved, placements=placement, panics=panics,
                 descriptors={k: sorted(v) for k, v in descriptors.items()}, reserves=reserves, memcpy=memcpy,
                 direct_candidates=len(calls), field_candidates=len(places), messages=sorted(messages))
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
