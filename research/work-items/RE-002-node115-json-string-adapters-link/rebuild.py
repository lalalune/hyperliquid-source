"""Link serde_json additional string writers in Linux x86-64 node #115."""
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
PROJECTS = [
    (3, "w3_alloy25", "e1816dc1d858037ab3d1ec08ceac4c05aa40065b36db2c2932586414fc230e22"),
    (3, "w3cs", "fa2716e8b57a9e785f62573ac7eb753d81cf58f9ef5a4ad2da19c75087982bda"),
    (5, "w5_serde_http", "11baa9c755ed377b6f9317947fc3c5c4cc6c20a25037dd7af01aec3eb3b41f59"),
]


def project(base, wave, name):
    return base / f"RE-002-node115-thinlto-wave{wave}-census" / name


def build(base, out):
    for wave, name, sha in PROJECTS:
        path = project(base, wave, name)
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

    units = {
        "alloy": unit(directory, "thinlto_w3_alloy25-*.thinlto_w3_alloy25.*-cgu.07.rcgu.o"),
        "cs": unit(directory, "thinlto_w3cs-*.thinlto_w3cs.*-cgu.05.rcgu.o"),
        "http": unit(directory, "thinlto_w5_serde_http-*.thinlto_w5_serde_http.*-cgu.13.rcgu.o"),
    }
    tables = unit(directory, "thinlto_w3cs-*.serde_json-*-cgu.06.rcgu.o.rcgu.o")
    extra = unit(directory, "thinlto_w5_serde_http-*.thinlto_w5_serde_http.*-cgu.14.rcgu.o")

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


    def prior_data(key, sha, sha_code):
        root = base / ("RE-002-node115-"+key)
        info, code = (root / "census.json").read_bytes(), (root / "bodies.bin").read_bytes()
        require(digest(info) == sha and digest(code) == sha_code, key)
        saved[key] = (sha, sha_code)
        return json.loads(info), code

    saved = {}
    meta, early = prior_data("thinlto-wave4-census",
                             "e10d28380eb8adb98bd7f5b9acea5d0927ba357445c71b61eba431e7995c7ba4",
                             "2c1b3154a658b8c0714ff25b8cdcb61c2d884e5d325396919cedf9dbd2924b16")
    rows = {r["start"]: (r, early) for r in meta["records"]}
    meta, newer = prior_data("thinlto-wave5-census",
                             "0de4e72f8d17d30fb6ec964e2b24b36417ee81dd0fc2f6dfc2be05a336433f0b",
                             "20e3f60076cbb65eb5865876baddaa6ac937238d5cb2a11fccbeff0489430a54")
    rows.update({r["start"]: (r, newer) for r in meta["records"]})
    require(len(seeds) == 5, "writer group")
    for v, seed in seeds.items():
        o = units[seed["unit"]]
        s = method(o, seed["section"])
        r, code = rows[v]
        i = r["source_offset"]
        require(s[0] == r["symbol"] and r["end"]-v == s[4] and code[i:i+s[4]] == o.symbol_bytes(s)
                and [(x["offset"], x["kind"], x["addend"]) for x in r["relocations"]] ==
                [(p, k, a) for p, k, a, n in relocations(o, s)], "prior compiler evidence")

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
    reserve_name, = {n for p, k, a, n in relocations(units['cs'], method(units['cs'], 385)) if k == 4}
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

    def insns(v):
        b = at(v, frames[v]["end"]-v)
        evidence.append(dict(start=v, length=len(b), credited=False, sha256=digest(b)))
        return {i.address-v: i for i in prior["MD"].disasm(b, v)}

    def direct(op):
        require(op.mnemonic == "call" and op.bytes[0] == 0xe8, "call instruction")
        return op.operands[0].imm

    def text_address(op):
        require(op.mnemonic == "lea" and op.op_str.startswith("rsi, [rip"), "string LEA")
        return op.address+op.size+op.disp

    # Each caller emits the comma and colon around an external string
    # key. Their two write_all edges coincide. Use the single quote
    # byte in the eight bytes preceding the punctuation pair.
    placement = {}
    for v, offsets in ((0x173e680, (40, 55, 79, 89, 104)), (0x25b8b70, (42, 57, 81, 95, 110))):
        ins = insns(v)
        x, y, call, z, w = [ins[i] for i in offsets]
        comma, colon = text_address(x), text_address(z)
        writer = direct(y)
        target = direct(call)
        require(seeds[target]["length"] == 295 and writer == direct(w)
                and frames[writer]["end"]-writer in (314, 344)
                and colon == comma+1 and at(comma, 2) == b",:", "independent write_all caller")
        # Use the punctuation run bounded by the immediately preceding
        # indentation or closing brace and the adjacent JSON tokens.
        prefix = at(comma-8, 8)
        require(prefix.count(b'"') == 1, "unique quote before punctuation")
        quote = comma-8+prefix.index(b'"')
        placement[target] = dict(caller=v, sites=offsets, quote=quote, writer=writer, comma=comma, colon=colon)

    for v, before, after in ((0x2f1c8c0, (0x2f1c7c0, 181), (0x2f1cb90, 397)),
                             (0x46705e0, (0x466fe10, 572), (0x4670ae0, 253))):
        a, b = [direct(insns(t)[p]) for t, p in (before, after)]
        require(a == b and a in reserves and v-4096 < before[0] < v < after[0] < v+4096, "reserve neighbors")
        placement[v] = dict(reserve=a, sites=[before, after])

    def witness(v, j):
        o = units["http"]
        s = method(o, j)
        source = o.symbol_bytes(s)
        require(v in by_size[len(source)], "external method extent")
        raw = at(v, len(source))
        fields = relocations(o, s)
        slots = [v+p-a+struct.unpack_from("<i", raw, p)[0] for p, k, a, n in fields]
        require(link(v, source, fields, slots) == raw, "external method")
        evidence.append(dict(start=v, source_symbol=s[0], length=len(source), source_sha256=digest(source),
                             fields=fields, bindings=slots, credited=False, sha256=digest(raw)))
        return {f[0]: q for f, q in zip(fields, slots, strict=True)}

    entry = witness(0x25ad070, 199)
    value = witness(0x25bf910, 349)
    buf = entry[112]
    require(seeds[buf]["length"] == 736 and entry[181] == value[824] == value[1018] == 0x25bf910
            and all(value[p] == buf for p in (226, 466, 747, 946)), "shared string calls")
    put = entry[88]
    require(put == entry[150] and links[put] in by_size[175] and
            all(value[p] == put for p in (133, 325, 404, 549, 618, 709, 803, 913, 1002, 1076)),
            "BytesMut calls")
    require(entry[82] == value[700] == value[907] and entry[144] == value[794] == value[996],
            "map punctuation")
    require(value[609]+2 == value[493] and at(value[609], 7) == b'}"false' and
            value[609]+1 == placement[0x25bf160]["quote"], "quote between closing brace and false")
    failure, loc, panic = entry[188], entry[252], entry[258]
    require(failure == entry[197] == value[1105] and loc == value[1137] and panic == value[1143],
            "shared data and arithmetic panic")

    def descriptor(i, addr):
        (offset, k, add, ref), = extra.rels(i)
        payload = extra.section(i)
        n, = struct.unpack_from("<Q", payload, 8)
        blob = extra.section(ref[2])[ref[3]+add:ref[3]+add+n]
        require((offset, k) == (0, 1) and len(payload) == 24, "descriptor layout")
        symbol_name, = [s[0] for s in extra.syms if s[2] == i and s[4] == 24]
        return symbol_name, blob, payload[8:], at(addr+8, 16)

    failed_name, msg, src, dest = descriptor(614, failure)
    require(src == dest and msg == b"failed to write whole buffer" and
            at(links[failure], len(msg)) == msg, "write failure descriptor")
    loc_name, file, src, dest = descriptor(641, loc)
    size, line, col = struct.unpack("<QII", dest)
    require(struct.unpack("<QII", src) == (len(file), 1268, 9)
            and file.endswith(b"/bytes-1.12.1/src/bytes_mut.rs") and
            (line, col) == (1178, 9) and at(links[loc], size).endswith(b"/z_vendor/bytes/src/bytes_mut.rs"),
            "bytes Location drift")
    placement[buf] = dict(put=put, failure=failure, location=loc, panic=panic, quote=value[609]+1,
                          compiler_line=1268, node_line=line)
    require(seeds.keys() == placement.keys(), "writer placements")

    def resolve(v, obj, field, r):
        p, k, a, n = field
        item = placement[v]
        if k == 9:
            if n == "memcpy":
                return memcpy, "GLOB_DAT"
            if "3ser6ESCAPE" in n:
                return table_slots[esc[0]], "ESCAPE"
            if "10HEX_DIGITS" in n:
                return table_slots[digits[0]], "HEX_DIGITS"
            if "9put_slice" in n:
                return item["put"], "external BytesMut uses"
            require("panic_const_sub_overflow" in n, "panic")
            return item["panic"], "BytesMut subtraction panic"
        if k == 4:
            if "do_reserve_and_handle" in n:
                return item["reserve"], "flanking direct calls"
            require("3std2io5Write9write_all" in n, "write_all")
            return item["writer"], "shared writer"
        require(k == 2, "string data")
        if n == loc_name:
            return item["location"], "shared Location"
        if n == failed_name:
            return item["failure"], "shared write failure"
        require(r[2] and obj.section(r[2]) == b'"', "quote literal")
        return item["quote"], "caller punctuation"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = defaultdict(set)
    choices[4].update(reserves)
    choices[9].update(table_slots.values())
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
                    candidate_fields = relocations(o, candidate)
                    require([(p, k, a, n.split("17h")[0]) for p, k, a, n in candidate_fields] ==
                            [(p, k, a, n.split("17h")[0]) for p, k, a, n in fields], "alias field roles")
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           same_fields=relocations(o, candidate) == fields))
    require([len(aliases[v]) for v in sorted(seeds)] == [1, 1, 1, 2, 2], "source alias counts")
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
                                method="Wave 4 and Wave 5 string writers",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    # Reconcile the independent external-slot packet only after all five
    # complete compiler bodies and bindings have been reconstructed.
    ext = base / "RE-002-node115-thinlto-external-slots-link"
    log, data = (ext / "linked-comparison.json").read_bytes(), (ext / "linked-code.bin").read_bytes()
    require(digest(log) == "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51"
            and digest(data) == "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43", "external slots")
    older = json.loads(log)
    require(older["target_sha256"] == TARGET, "slot target")
    previous = {}
    for row in older["records"]:
        v = row["start"]
        if v not in methods:
            continue
        obj, s, src, fields, slots, complete = methods[v]
        i = row["source_offset"]
        partial = data[i:i+len(complete)]
        retain = row["placed"]
        require(row["id"] == seeds[v]["id"] and row["end"] == v+len(complete)
                and digest(src) == row["unlinked_sha256"] and digest(partial) == row["source_body_sha256"]
                and digest(complete) == row["target_body_sha256"], "external slot body")
        require([p for p, k, a, n in fields if p not in retain] == [r["offset"] for r in row["relocations"]],
                "remaining slot geometry")
        independent = bytearray(src)
        for p in retain:
            independent[p:p+4] = complete[p:p+4]
        require(partial == independent and sum(x == y for x, y in zip(partial, complete)) == row["after"],
                "previous slots agree")
        previous[v] = dict(before=row["before"], after=row["after"], placed=retain, sha256=digest(partial))
    require(sorted(r["placed"] for r in previous.values()) == [[154, 520], [154, 520], [732]],
            "two memcpy pairs and one overflow")
    proof = dict(compiler_candidates=aliases, prior=saved, placements=placement, reserves=reserves,
                 table_start=start, table_length=len(block), table_sha256=digest(block), tables=table_slots,
                 table_corruptions=len(block), memcpy=memcpy, prior_slots=previous)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), locks=PROJECTS,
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
    for wave, name, sha in PROJECTS:
        require(digest((project(base, wave, name) / "Cargo.lock").read_bytes()) == sha, "locked project")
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
