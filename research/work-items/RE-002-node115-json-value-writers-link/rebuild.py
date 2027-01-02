"""Link serde_json Value and sequence writers in Linux x86-64 node #115."""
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
        path, = sorted(root.glob(pattern))
        return prior["NAME"]["Object"](path.read_bytes())

    units = {
        "http": unit(directory, "thinlto_w5_serde_http-*.thinlto_w5_serde_http.*-cgu.13.rcgu.o"),
    }
    tables = unit(directory, "thinlto_w5_serde_http-*.serde_json-*-cgu.10.rcgu.o.rcgu.o")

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
    rows = {}
    meta, newer = prior_data("thinlto-wave5-census",
                             "0de4e72f8d17d30fb6ec964e2b24b36417ee81dd0fc2f6dfc2be05a336433f0b",
                             "20e3f60076cbb65eb5865876baddaa6ac937238d5cb2a11fccbeff0489430a54")
    rows.update({r["start"]: (r, newer) for r in meta["records"]})
    require(len(seeds) == 3, "writer group")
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
    def helper(folder, sha, offset, length):
        code = (base / ("RE-002-node115-"+folder+"-link") / "linked-code.bin").read_bytes()
        require(digest(code) == sha, "independent linked helper")
        witness = code[offset:offset+length]
        match, = [v for v in by_size[length] if at(v, length) == witness]
        evidence.append(dict(start=match, length=length, credited=False, sha256=digest(witness),
                             packet=folder, packet_sha256=sha, packet_offset=offset))
        return slot(match)

    put = helper("bytes-block", "6c4a4908e8ca22c900716799f92844d7282cc24a8b55fcb2f40672345901cf6f", 7468, 175)
    io = helper("serde-json-helper", "a0e93a63294416d45366c25a0e9e58b390a43ec21cf151f168b18cf684b7ac63", 19577, 120)
    zmij = helper("zmij-source", "41eab7fbae05c1b6cd8729625af204eca4421b31206614d3568f8af5c0a183a2", 1050, 945)
    http = units["http"]

    # Find the escaped string writer afresh. Only an external, uncredited
    # function supplies displacements. Do not consume another method's
    # placements if that would require reading any of the measured bytes.
    s = method(http, 220)
    source = http.symbol_bytes(s)
    fields = relocations(http, s)
    candidates = []
    for v in by_size[len(source)]:
        b = at(v, len(source))
        slots = [v+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, n in fields]
        if link(v, source, fields, slots) != b:
            continue
        candidates.append((v, {f[0]: q for f, q in zip(fields, slots, strict=True)}))
    (writer, refs), = candidates
    require(refs[57] == refs[692] and at(refs[57], 1) == b'"'
            and refs[90] == refs[546] == table_slots[esc[0]] and refs[281] == table_slots[digits[0]]
            and all(refs[p] == put for p in (66, 227, 380, 492, 625, 701))
            and refs[78] == refs[529] == refs[681], "external BytesMut writer")
    evidence.append(dict(start=writer, length=len(source), credited=False, fields=fields,
                         bindings=refs, sha256=digest(at(writer, len(source))), source_sha256=digest(source),
                         source_symbol=s[0], eligible=len(by_size[len(source)])))
    failure, loc, panic = refs[78], refs[726], refs[732]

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

    def rip(v):
        b = at(v, frames[v]["end"]-v)
        return [(i.address-v, i.mnemonic, i.address+i.disp+i.size)
                for i in prior["MD"].disasm(b, v) if "rip" in i.op_str]

    # The matching caller only requires the role of the numeric serializer.
    # Its Wave 5 code differs in the integer conversions and cannot be credited.
    numeric = []
    for v in by_size[522]:
        refs = rip(v)
        if [q for p, op, q in refs if op == "call" and q == put] == [put]*4:
            numeric.append((v, refs))
    (number, refs), = numeric
    addresses = [q for _, _, q in refs]
    null = addresses[2]
    require(addresses == [put, put, null, put, zmij, put, failure, io, failure, io, loc, panic]
            and at(null, 4) == b"null" and links[panic] in by_size[25], "numeric serializer")
    other = method(http, 548)
    require("number..Number" in other[0] and other[4] == 599, "separate numeric serializer")
    evidence.append(dict(start=number, length=522, eligible=len(by_size[522]), credited=False, refs=refs,
                         sha256=digest(at(number, 522)), unlinked_sha256=digest(http.symbol_bytes(other)),
                         source_length=other[4], source_symbol=other[0]))

    # A bool map-entry writer independently identifies the punctuation,
    # unreachable Location and panic slot used with this serializer.
    peer = 0x25b8b70
    refs = rip(peer)
    comma, colon, true, false, error, message, location, unreachable = [q for p, op, q in refs]
    require([p for p, op, q in refs] == [42, 95, 131, 138, 198, 204, 211, 223]
            and error == io and links[unreachable] in by_size[18] and at(message, 40) == http.section(762)
            and at(true, 4) == b"true" and at(false, 5) == b"false" and false+7 == comma
            and colon == comma+1 and refs[0][1] == refs[1][1] == "lea", "bool entry writer")
    require(at(false-2, 12) == b'}"false[{,:]' and candidates[0][1][57] == false-1, "punctuation run")
    evidence.append(dict(start=peer, length=frames[peer]["end"]-peer, credited=False, refs=refs,
                         sha256=digest(at(peer, frames[peer]["end"]-peer))))

    def verify_location(j, loc):
        (p, k, a, r), = http.rels(j)
        path = http.section(r[2])[r[3]+a:].split(b"\0", 1)[0]
        n, line, col = struct.unpack_from("<QII", http.section(j), 8)
        length, l, c = struct.unpack("<QII", at(loc+8, 16))
        require((p, k, n, l, c) == (0, 1, len(path), line, col)
                and path.endswith(b"/serde_json-1.0.154/src/ser.rs")
                and at(links[loc], length).endswith(b"/z_vendor/serde_json/src/ser.rs"),
                "unreachable Location")

    verify_location(806, location)

    # These existing compiler matches establish FDE starts. The compiler
    # jump table can be located from those starts, separately from code.
    placements = {r["section"]: v for v, r in seeds.items()}
    require(sorted(placements) == [147, 199, 349], "W5 serde writer sections")
    placements.update({220: writer, 548: number})
    rels = http.rels(351)
    require(http.section(351) == bytes(24) and [p for p, k, a, r in rels] == list(range(0, 24, 4))
            and all(k == 2 and r[2] == 349 and not r[3] for p, k, a, r in rels), "value table")
    edges = [placements[r[2]]+a-p for p, k, a, r in rels]
    require(all(placements[349] <= q < frames[placements[349]]["end"] for q in edges), "case edges")
    table, = [ro+i*4 for i, (d,) in enumerate(struct.iter_unpack("<i", data[:len(data)//4*4]))
              if d+ro+i*4 == edges[0] and data[i*4:i*4+24] == struct.pack("<6i", *(q-ro-i*4 for q in edges))]
    body = struct.pack("<6i", *(q-table for q in edges))
    require(body == at(table, 24), "linked jump table")
    for i in range(24):
        test = bytearray(body)
        test[i] ^= 1
        require(test != at(table, 24), "jump table mutation")

    literals = {b"null": null, b"true": true, b"false": false, b"}": false-2,
                b"[": false+5, b"{": false+6, b",": comma, b":": colon, b"]": colon+1}
    require(all(at(q, len(x)) == x for x, q in literals.items()), "token bytes")

    def resolve(v, obj, field, r):
        p, k, a, n = field
        require(a == -4, "PC addend")
        if k == 9:
            if "9put_slice" in n:
                return put, "put_slice"
            if "5Error2io" in n:
                return io, "error conversion"
            if "panic_const_sub_overflow" in n:
                return panic, "BytesMut subtraction"
            require("9panicking5panic" in n, "panic call")
            return unreachable, "external panic call"
        if k == 4:
            require(r[2] in (147, 220, 349, 548), "method role")
            return placements[r[2]], "external serializer" if r[2] in (220, 548) else "W5 FDE"
        require(k == 2, "data reference")
        if n == loc_name:
            return loc, "BytesMut Location"
        if n == failed_name:
            return failure, "write failure"
        if r[2] == 351:
            return table, "Value case table"
        if r[2] == 762:
            return message, "unreachable message"
        if r[2] == 806:
            return location, "unreachable Location"
        chunk = obj.section(r[2])[r[3]:]
        token = chunk[:r[4]] if r[4] else chunk
        require(token in literals, "JSON token")
        return literals[token], "JSON token"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = defaultdict(set)
    choices[4].update(placements.values())
    choices[9].update(table_slots.values())
    choices[9].add(zmij)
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
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*3, "source alias counts")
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
                                method="Wave 5 Value writers",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    # Reconcile the independent external-slot packet only after all three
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
    require(sorted(r["placed"] for r in previous.values()) == [[245, 258], [292], [1143]],
            "three earlier panic placements")
    proof = dict(compiler_candidates=aliases, prior=saved, placements=placements, prior_slots=previous,
                 escape_start=start, escape_sha256=digest(block), tables=table_slots,
                 jump_table=table, jump_bytes=len(body), jump_sha256=digest(body), destinations=edges,
                 jump_corruptions=len(body), compiler_line=1268, node_line=line, column=col)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), locks=PROJECTS,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses=evidence, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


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
