"""Link serde_json map key and sequence writers in Linux x86-64 node #115."""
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
        "http": unit(directory, "thinlto_w5_serde_http-*.thinlto_w5_serde_http.*-cgu.13.rcgu.o"),
    }
    tables = unit(directory, "thinlto_w5_serde_http-*.serde_json-*-cgu.10.rcgu.o.rcgu.o")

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
    rows = {}
    meta, newer = prior_data("thinlto-wave5-census",
                             "0de4e72f8d17d30fb6ec964e2b24b36417ee81dd0fc2f6dfc2be05a336433f0b",
                             "20e3f60076cbb65eb5865876baddaa6ac937238d5cb2a11fccbeff0489430a54")
    rows.update({r["start"]: (r, newer) for r in meta["records"]})
    require(len(seeds) == 8, "writer group")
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
    reserve_name, = {n for p, k, a, n in relocations(units["http"], method(units["http"], 592)) if k == 4 and "do_reserve_and_handle" in n}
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

    # Reconstruct each candidate contents helper from this build, using
    # its table pointers and allocator calls. The reserve destination
    # identifies one helper among the six compiler copies.
    http = units["http"]
    helpers = {}
    names = [s for s in http.syms if s[1] == 2 and s[2] == 226]
    require(len(names) == 2 and names[0][4] == names[1][4] == 552, "contents symbol aliases")
    raw = http.symbol_bytes(names[0])
    fields = relocations(http, names[0])
    for v in by_size[len(raw)]:
        b = at(v, len(raw))
        reserve = v+342+struct.unpack_from("<i", b, 338)[0]
        if reserve not in reserves:
            continue
        mapping = {**table_slots, "memcpy": memcpy, reserve_name: reserve}
        slots = [mapping[name] for p, k, a, name in fields]
        if link(v, raw, fields, slots) == b:
            require(reserve not in helpers, "unique helper per reserve")
            helpers[reserve] = v
            evidence.append(dict(start=v, length=len(b), sha256=digest(b), source_sha256=digest(raw),
                                 source_symbols=[s[0] for s in names], fields=fields,
                                 bindings=slots, credited=False))
    require(len(helpers) == 6, "contents copies")

    def verify_location(j, loc):
        (p, k, a, r), = http.rels(j)
        path = http.section(r[2])[r[3]+a:].split(b"\0", 1)[0]
        n, line, col = struct.unpack_from("<QII", http.section(j), 8)
        length, l, c = struct.unpack("<QII", at(loc+8, 16))
        require((p, k, n, l, c) == (0, 1, len(path), line, col)
                and path.endswith(b"/serde_json-1.0.154/src/ser.rs")
                and at(links[loc], length).endswith(b"/z_vendor/serde_json/src/ser.rs"),
                "unreachable Location")

    # Four disjoint nearby writers have at least four direct reserve
    # calls and an unreachable branch identifying the literal and
    # Location. In three groups, the consecutive compiler descriptors
    # also identify serialize_key three records before serialize_element.
    peers = {}
    for v, p, j in ((0x159ca40, 219, 806), (0x2607a40, 436, 812),
                    (0x4713db0, 805, 812), (0x510d4b0, 808, 812)):
        b = at(v, frames[v]["end"]-v)
        instructions = {op.address-v: op for op in prior["MD"].disasm(b, v)}
        direct = {i: op.operands[0].imm for i, op in instructions.items()
                  if op.mnemonic == "call" and op.bytes[0] == 0xe8 and op.operands[0].imm in helpers}
        reserve, = set(direct.values())
        require(len(direct) >= 4, "peer reserve calls")
        msg, pos, count, call = [instructions[i] for i in (p-7, p, p+7, p+12)]
        require(msg.mnemonic == pos.mnemonic == "lea" and msg.op_str.startswith("rdi, [rip")
                and pos.op_str.startswith("rdx, [rip") and count.mnemonic == "mov"
                and count.op_str == "esi, 0x28" and call.bytes[:2] == b"\xff\x15", "panic site")
        literal, loc, panic = [op.address+op.size+op.disp for op in (msg, pos, call)]
        require(http.section(762) == at(literal, 40) and links[panic] in by_size[18], "panic operands")
        first = loc-24*((j-806)//2)
        for section in range(806, j+1, 2):
            verify_location(section, first+24*((section-806)//2))
        evidence.append(dict(start=v, length=len(b), sha256=digest(b), reserve_calls=direct, field=p,
                             literal=literal, location=loc, panic=panic, credited=False))
        peers[v] = dict(anchor=v, reserve=reserve, contents=helpers[reserve], literal=literal, panic=panic,
                        key=first, element=loc if j == 812 else None)
    require(len({p["panic"] for p in peers.values()}) == 1, "one core panic slot")
    placement = {}
    for v in seeds:
        nearest = min(peers, key=lambda x: abs(x-v))
        placement[v] = peers[nearest]
        require(abs(nearest-v) < 131072 and (seeds[v]["length"] == 520 or peers[nearest]["element"]),
                "local writer cohort")

    def resolve(v, obj, field, r):
        p, k, a, n = field
        item = placement[v]
        if k == 9 and n == "memcpy":
            return memcpy, "GLOB_DAT"
        if k == 9 and "9panicking5panic" in n:
            return item["panic"], "external panic call"
        if k == 4 and n == reserve_name:
            return item["reserve"], "external reserve calls"
        if k == 4 and r[2] == 226:
            return item["contents"], "contents helper by reserve"
        require(k == 2 and r[2] in (762, 806, 812), "data reference")
        return item[{762: "literal", 806: "key", 812: "element"}[r[2]]], "panic data"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = defaultdict(set)
    choices[4].update(set(reserves) | set(helpers.values()))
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
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*8, "source alias counts")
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
                                method="Wave 5 Compound writers",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    # Reconcile the independent external-slot packet only after all eight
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
    require(sorted(r["placed"] for r in previous.values()) == [[145, 364]]*4+[[159, 379]]*4,
            "eight memcpy and core panic pairs")
    proof = dict(compiler_candidates=aliases, prior=saved, placements=placement, reserves=reserves,
                 table_start=start, table_length=len(block), table_sha256=digest(block), tables=table_slots,
                 table_corruptions=len(block), memcpy=memcpy, prior_slots=previous, helpers=helpers)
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
