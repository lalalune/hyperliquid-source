"""Link serde_json short and long integers in Linux x86-64 node #115."""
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
    (2, "w2_revm40", 2, 3, "07bd78ef3ada96d662bc64bdb55f7e2aa15d629c93dc719a7b20ff4a66f3560e"),
    (2, "w2_alloy_evm", 1, 1, "9e9ebfddc2c89a3d75d737a80a02793fe9ae5a1e0b6c791fc0cb45246014c7f0"),
    (3, "w3_net_async", 14, 1, "0bf4e3419521feb0cb2399c7a93e363e398b1032b3069f8e08b9559e79d9a96a"),
]


def project(base, wave, name):
    return base / f"RE-002-node115-zforks-wave{wave}-byte-matches" / name


def build(base, out):
    for wave, name, i, j, sha in PROJECTS:
        path = project(base, wave, name)
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                        "--target", "x86_64-unknown-linux-gnu", "--manifest-path", path / "Cargo.toml",
                        "--target-dir", out / f"w{wave}"],
                       env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out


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

    units = {}
    for wave, name, i, j, sha in PROJECTS:
        root = directory / f"w{wave}/x86_64-unknown-linux-gnu/release/deps"
        units[name] = unit(root, f"zforks_{name}-*.zforks_{name}.*-cgu.{i:02}.rcgu.o")
        units[name+"_json"] = unit(root, f"zforks_{name}-*.serde_json-*-cgu.{j:02}.rcgu.o.rcgu.o")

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

    decoded = {}

    def decode(v):
        if v not in decoded:
            b = at(v, frames[v]["end"]-v)
            evidence.append(dict(start=v, length=len(b), credited=False, sha256=digest(b)))
            decoded[v] = {i.address-v: i for i in prior["MD"].disasm(b, v)}
        return decoded[v]

    def unwind(start, obj, func):
        report = prior["profile"](image, frames[start], obj, func, links)
        fde = bytearray.fromhex(report["source_fde"])
        cie = bytearray.fromhex(report["source_cie"])
        f, c = (int(report[x], 16) for x in ("fde_va", "cie_va"))
        struct.pack_into("<Ii", fde, 4, f+4-c, start-f-8)
        if report["lsda"]:
            slot, = [q for q, target in links.items() if target == 0x5cad7b0]
            require(slot == report["personality_slot"], "unique personality slot")
            struct.pack_into("<i", cie, 19, slot-c-19)
            struct.pack_into("<i", fde, 17, int(report["lsda"], 16)-f-17)
        require(cie.hex() == report["target_cie"] and fde.hex() == report["target_fde"],
                "linked unwind bytes")
        return report

    linked_proofs = {}

    def packet(name, metadata, sha, filename, code_sha):
        path = base / ("RE-002-node115-"+name)
        report = (path / metadata).read_bytes()
        code = (path / filename).read_bytes()
        require(digest(report) == sha and digest(code) == code_sha, "prior packet "+name)
        linked_proofs[name] = [sha, code_sha]
        return {r["start"]: r for r in json.loads(report)["records"]}, code

    prior_sources = {
        390: packet("zforks-wave2-byte-matches", "records.json",
                    "b3f643823291f485f50fada6b8d3040aa80759934ef1a6b4316b8c290d7f3795", "bodies.bin",
                    "20a6f0573c55034edf1852520f65e2d48d6efd59b377861e699575da3a92bac6"),
        391: packet("zforks-wave3-byte-matches", "records.json",
                    "1636da857dcf05ff78f791a97e363b3c663f939d91310440d70b77a3a9efaea6", "bodies.bin",
                    "3ebd0d9095d56529d7eddadf38029a54098c26e16466f09032d1a17c5594dc88"),
        979: packet("thinlto-std-vendor-census", "census.json",
                    "422963cb59ad7cf883aaa834cf1ba20e9ee13719cc46ad61abbf4e92c8bd05c5", "bodies.bin",
                    "85aeee11cc9588a5fc032b1957de1b2c9dd851722cbb7318a50bf91ede521b74"),
    }
    prior_slices = {}
    for start, row in seeds.items():
        size = row["length"]
        records, code = prior_sources[size]
        rec = records[start]
        off = rec["source_offset"]
        obj = units[row["unit"]]
        sym = method(obj, row["section"])
        require(code[off:off+size] == obj.symbol_bytes(sym) and rec["end"] == start+size and
                [(r["offset"], r["kind"], r["addend"]) for r in rec["relocations"]] ==
                [f[:3] for f in relocations(obj, sym)], "prior compiler geometry")
        prior_slices[start] = dict(offset=off, candidates=rec["candidate_symbols"])

    def witness(v, key, section_id):
        obj = units[key]
        func = method(obj, section_id)
        original = obj.symbol_bytes(func)
        require(v in by_size[len(original)], "disjoint witness extent "+hex(v))
        raw = at(v, len(original))
        decoded = decode(v)
        fields = relocations(obj, func)
        refs = {}
        for p, k, a, n in fields:
            i, = [i for off, i in decoded.items() if off+i.size == p+4]
            require(a == -4 and k in (2, 4, 9), "external field")
            if k == 4:
                require(i.mnemonic in ("call", "jmp") and i.bytes[0] in (0xe8, 0xe9), "branch")
                q = i.operands[0].imm
            else:
                require("rip" in i.op_str and i.disp_offset+4 == i.size, "RIP-relative data")
                q = i.address+i.size+i.disp
            refs[p] = q
            sites[k, n].append((v, p, q))
        require(link(v, original, fields, list(refs.values())) == raw, "external compiler form "+hex(v))
        evidence[-1].update(source_symbol=func[0], source_sha256=digest(original), fields=fields,
                            bindings=list(refs.values()))
        return refs

    # Match wider and shorter readers by sharing their disjoint number
    # parser's full error pair. Two integer methods have equal length and
    # identical source bytes within one 4 KiB neighborhood.
    app = "w2_revm40"
    other = "w3_net_async"
    library = app+"_json"
    dec = witness(0x2f1afb0, library, 14)
    exp = witness(dec[86], library, 10)
    over = witness(0x2f1b110, library, 16)
    require(exp[510] == exp[551] == dec[321] == over[139] and
            links[exp[595]] == 0x2f1b110, "secondary arithmetic methods")
    decimal = slot(0x2f1afb0)
    extended = decimal+8
    require(extended+8 == exp[595], "secondary GOT neighbors")
    long = links[extended]
    require(frames[long]["end"]-long == 979 and
            (frames[dec[86]]["end"]+15) & -16 == long and
            (frames[long]["end"]+15) & -16 == 0x2f1afb0, "secondary parser order")
    peek, = [x for x in by_size[102] if (frames[x]["end"]+15) & -16 == dec[86]]
    e, f = decode(peek), decode(exp[510])
    for x, y in ((38, 22), (83, 52), (91, 60)):
        require(e[x].mnemonic == f[y].mnemonic == "call" and
                e[x].operands[0].imm == f[y].operands[0].imm, "shared error edges")
    require(e[83].operands[0].imm in by_size[242], "error cleanup extent")

    primary = (base / "RE-002-node115-json-numeric-link" / "linked-code.bin").read_bytes()
    sha = "67e58637fd07f9de777a1a11e5cc6318e60dd3a8e034b1404dcbd974fdbea118"
    require(digest(primary) == sha, "primary numeric methods")
    linked_proofs["json-numeric-link"] = [sha]
    slots = []
    for offset, size in ((2448, 339), (1977, 471), (2787, 167)):
        body = primary[offset:offset+size]
        u, = [v for v in by_size[size] if at(v, size) == body]
        slots.append(slot(u))
        evidence.append(dict(start=u, length=size, sha256=digest(body), credited=False,
                             packet="json-numeric-link", offset=offset))
    require(slots[0]+8 == slots[1] == slots[2]-8, "primary GOT neighbors")

    callers = {}
    for u in (0x15763b0, 0x17006b0, 0x1d76fd0, 0x3ef2ab0, 0x477a400, 0x525a070):
        a = witness(u, app, 99)
        require(a[606] == a[710], "two integer calls")
        callers[a[743], a[561]] = (u, a[606], slots[1])
    b = witness(0x1d76c80, other, 55)
    require(b[597] == b[754] and b[270] != a[274], "second reader calls")
    callers[b[796], b[548]] = (0x1d76c80, b[597], extended)
    require(len(callers) == 7, "seven distinct reader pairs")

    numbers = set()
    for _, v, _ in callers.values():
        numbers.update(q for q in by_size[834] if v-2048 <= q < v)
    require(len(numbers) == 7, "independent number candidates")
    placements = {}
    shared = {}
    for u in sorted(numbers):
        a = witness(u, app, 90)
        caller, v, long_slot = callers[a[678], a[776]]
        require(a[678] in by_size[102] and a[776] in by_size[71] and
                a[69] == a[402] and a[69] in by_size[648] and a[743]+8 == long_slot,
                "shared errors, exponent and decimal GOT")
        require(a[811]+24 == a[824] and a[817] == exp[631] == exp[644], "location and addition")
        for j, (line, col) in enumerate(((548, 27), (549, 13), (497, 43), (611, 19))):
            q = a[811]+24*j
            n, l, c = struct.unpack("<QII", at(q+8, 16))
            require((line, col) == (l, c) and at(links[q], n).endswith(b"/serde_json/src/de.rs"),
                    "ordered source locations")
        for p, t, j in ((139, 108, 286), (147, 116, 294), (483, 156, 334),
                        (541, 205, 401), (604, 264, 460)):
            require(a[p] == dec[t] == exp[j], "shared constants")
        require(shared.get("sub", a[830]) == a[830], "common subtraction")
        shared.update(sub=a[830])
        placements[v] = dict(number=u, caller=caller, peek=a[678], error=a[776], slot=long_slot,
                             location=a[811]+48, add=a[817])

    loc = exp[612]-4*24
    require(exp[612] == exp[625] and exp[638] == loc+6*24, "long integer location anchors")
    locations = {}
    for j, idx in enumerate((25, 27, 29, 31, 33, 35, 38)):
        q = loc+24*j
        n, line, col = struct.unpack("<QII", at(q+8, 16))
        stem = b"/serde_json/src/read.rs" if idx == 38 else b"/serde_json/src/de.rs"
        require((line, col) == struct.unpack_from("<II", units[library].section(idx), 16) and
                at(links[q], n).endswith(stem), "long integer location")
        locations[idx] = q
    literals = {}
    for p, k, a, ref in units[library].rels(10):
        if p in (286, 294, 334, 460):
            size = 8 if p == 334 else 16
            b = units[library].section(ref[2])[ref[3]:ref[3]+size]
            require(at(exp[p], size) == b, "literal content")
            literals[b] = exp[p]
    powers = units[library].section(37)
    require(len(powers) == 2472 and at(links[exp[401]], 2472) == powers, "power table")
    placements[long] = dict(exponent=dec[86], peek=peek, error=exp[510], decimal=decimal,
                            slot=extended, powers=exp[401], locations=locations,
                            add=exp[631], sub=shared["sub"])
    require(placements.keys() == seeds.keys(), "all independently placed")

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        loc = placements[v]
        require(a == -4, "PC addend")
        if k == 4:
            if "parse_number" in n:
                return loc["number"], "number by error pair"
            if "parse_exponent" in n:
                return loc["exponent"], "decimal overflow caller"
            if "peek_error" in n:
                return loc["peek"], "shared peek error"
            require("5error" in n, "error name")
            return loc["error"], "shared error"
        if k == 9:
            if "parse_long_integer" in n:
                return loc["slot"], "unique GOT between two overflow methods"
            if "POW10" in n:
                return loc["powers"], "309 powers"
            if "decimal_overflow" in n:
                return loc["decimal"], "decimal overflow GOT"
            op, = [key for key in ("add", "sub") if "panic_const_"+key+"_overflow" in n]
            return loc[op], "shared arithmetic overflow"
        require(k == 2, "relative data")
        if v != long:
            src = struct.unpack_from("<II", obj.section(ref[2]), 16)
            require(src == (491 if obj is units[other] else 497, 43), "integer location")
            loc.update(compiler_line=src[0], target_line=497, column=43)
            return loc["location"], "de.rs line 497"
        if ref[2] in locations:
            return locations[ref[2]], "long integer location"
        size = 8 if ref[2] == 9 else 16
        b = obj.section(ref[2])[ref[3]:ref[3]+size]
        return literals[b], "shared numeric literal"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = defaultdict(set)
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
                    require([(p, k, a) for p, k, a, n in candidate_fields] ==
                            [(p, k, a) for p, k, a, n in fields], "alias geometry")
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           fields=candidate_fields, same_fields=candidate_fields == fields))
    require([len(aliases[v]) for v in sorted(seeds)] == [1, 1, 2, 2, 3, 2, 1, 2], "source alias counts")
    # Audit both earlier partial links only after producing all eight
    # placements. Reproduce them from the compiler and check every field.
    partials = []
    seen = set()
    _, _, raw, fields, destinations, final = methods[long]
    for name, report_sha, code_sha, count in (
        ("external-slots-link", "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51",
         "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43", 6),
        ("constant-references", "125cde0266eaad95914fa30e2f192850e18cea2e7c6220fb9b06714ce0980af3",
         "5492493a43deba55a00817f69427ad5ba000debb5c67cf932a4ac934cab77aab", 4),
    ):
        rows, data = packet("thinlto-"+name, "linked-comparison.json", report_sha, "linked-code.bin", code_sha)
        row = rows[long]
        added = set(row["placed"]) if "placed" in row else {f["offset"] for f in row["fields"]}
        require(len(added) == count and not seen & added and row["id"] == seeds[long]["id"], "prior IDs")
        seen.update(added)
        pairs = [(f, q) for f, q in zip(fields, destinations, strict=True) if f[0] in seen]
        body = link(long, raw, [f for f, q in pairs], [q for f, q in pairs])
        off = row["source_offset"]
        require(len(pairs) == len(seen) and body == data[off:off+len(raw)] and
                digest(body) == row["source_body_sha256"], "partial replay")
        for f in row.get("fields", []):
            require(any(j[0] == f["offset"] and q == f["va"] for j, q in pairs), "constant address")
        partials.append(dict(packet=name, offset=off, sha256=digest(body), added=sorted(added),
                             placements={f[0]: q for f, q in pairs}, previous_equal=row["after"]))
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
                            unwind=unwind(v, t, s),
                            new=row["new"], start_evidence=dict(
                                method="lookahead callers and neighboring overflow methods",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, partials=partials,
                 powers_sha256=digest(powers), placements=placements, prior_slices=prior_slices)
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
    for wave, name, i, j, sha in PROJECTS:
        require(digest((project(base, wave, name) / "Cargo.lock").read_bytes()) == sha, "locked project")
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        directory = args.objects or build(base, (args.build_dir or Path(tmp) / "build").resolve())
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
