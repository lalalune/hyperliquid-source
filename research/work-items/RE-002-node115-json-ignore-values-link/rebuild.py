"""Link JSON value skipping in Linux x86-64 node #115."""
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

    rows, bodies = packet("zforks-wave2-byte-matches", "records.json",
                          "b3f643823291f485f50fada6b8d3040aa80759934ef1a6b4316b8c290d7f3795", "bodies.bin",
                          "20a6f0573c55034edf1852520f65e2d48d6efd59b377861e699575da3a92bac6")
    for start, row in seeds.items():
        rec = rows[start]
        off = rec["source_offset"]
        obj = units[row["unit"]]
        sym = method(obj, row["section"])
        require(bodies[off:off+row["length"]] == obj.symbol_bytes(sym) and
                rec["end"] == start+row["length"] and rec["symbol"] == sym[0] and
                [(r["offset"], r["kind"], r["addend"]) for r in rec["relocations"]] ==
                [f[:3] for f in relocations(obj, sym)], "prior compiler geometry")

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

    def artifact(name, sha):
        payload = (base / ("RE-002-node115-"+name+"-link") / "linked-code.bin").read_bytes()
        require(digest(payload) == sha, "prior linked helper "+name)
        linked_proofs[name] = sha
        return payload

    def helper(name, sha, offset, size):
        body = artifact(name, sha)[offset:offset+size]
        v, = [u for u in by_size[size] if at(u, size) == body]
        evidence.append(dict(start=v, length=size, sha256=digest(body), credited=False, packet=name,
                             offset=offset))
        return slot(v)

    ignore_str = helper("serde-json-reader", "156ae9c1f035f81d41c5ab28f9b633468f06600e3facfd772da0ac8ac9e2e7c0",
                        2660, 315)
    panic = helper("sysroot-call", "3640827d96640e850cd5d3241c4a2b445f15973bd514fe70bdf77f0c848d867c",
                   3304, 18)
    reserves = artifact("sort-reverse", "e7924cb6c81f438c09550fff3e2aa2b10900c26d7186162ac3900592c6d6d8ca")
    # Follow two disjoint paths to the allocation helper in each region.
    # The middle region has no direct reserve caller within 192 KiB.
    paths = [
        ((0x1576a40, 534), (0x156f680, 620)),
        ((0x1702680, 284), (0x1703950, 185)),
        ((0x1d748a0, 75, 588, 3477, 341), (0x1d75220, 73, 370, 1409, 234)),
        ((0x3ee77f0, 216), (0x3ee7590, 171)),
        ((0x526e1a0, 112), (0x526e2b0, 94)),
    ]

    def reserve(chain):
        v = chain[0]
        for offset in chain[1:]:
            i = decode(v)[offset]
            require(i.mnemonic in ("call", "jmp") and i.bytes[0] in (0xe8, 0xe9), "reserve branch")
            v = i.operands[0].imm
        require(v in by_size[142], "reserve extent")
        return v

    info = {}
    choices = defaultdict(set)
    displacements = {}
    msg = b"internal error: entered unreachable code"
    require(data.count(msg) > 1, "duplicate diagnostics")
    for v, chains in zip(sorted(seeds), paths, strict=True):
        row = seeds[v]
        key = row["unit"]
        obj = units[key]
        reserve_pc, = set(map(reserve, chains))
        body = at(reserve_pc, 142)
        offset = reserves.find(body)
        require(offset >= 0 and reserves.count(body) == 1, "linked reserve witness")
        evidence.append(dict(start=reserve_pc, length=142, sha256=digest(body), credited=False,
                             packet="sort-reverse", offset=offset))
        # The 586-byte integer-skipping helper and the decimal parser
        # independently call the same two errors.
        skip, = [q for q in by_size[586] if v < q < v+8192]
        skip_edges = witness(skip, key, 95 if row["length"] == 1516 else 94)
        peek, error = skip_edges[67], skip_edges[577]
        require(peek in by_size[102] and error in by_size[71], "parser error lengths")
        numbers = []
        for q in by_size[834]:
            if not v < q < skip:
                continue
            rec = witness(q, key, 90 if key == "w2_revm40" else 91)
            if (rec[678], rec[776]) == (peek, error):
                numbers.append((q, rec))
        (number, fields), = numbers
        exponent = fields[69]
        exp = witness(exponent, key, 96 if key == "w2_revm40" else 97)
        require(exponent == fields[402] and exp[510] == exp[551] == error and
                fields[817] == exp[631] == exp[644], "shared error and addition")
        de = fields[811]-48
        read = exp[638]
        require(fields[824] == de+72 and exp[612] == exp[625] == de+120, "Location order")
        for address, line, col, filename in ((de, 1186, 34, b"de.rs"), (de+24, 1176, 38, b"de.rs"),
                                             (read, 570, 9, b"read.rs")):
            n, l, c = struct.unpack("<QII", at(address+8, 16))
            require((line, col) == (l, c) and at(links[address], n).endswith(b"/serde_json/src/"+filename),
                    "target source location")
        sec = row["section"]
        f = method(obj, sec)
        raw = obj.symbol_bytes(f)
        refs = obj.rels(sec)
        j = refs[0][3][2]
        table = obj.rels(j)
        require(obj.section(j) == bytes(132) and [p for p, k, a, r in table] == list(range(0, 132, 4))
                and all(k == 2 and r[2] == sec and not r[3] for p, k, a, r in table), "dispatch layout")
        targets = [a-p for p, k, a, r in table]
        starts = {i.address for i in prior["MD"].disasm(raw, 0)}
        require(all(delta in starts for delta in targets), "dispatch destinations")
        displacements[v] = targets
        cases = []
        for p, k, a, r in refs:
            if k != 2 or r[2] == j:
                continue
            b = obj.section(r[2])
            if b == msg:
                continue
            cases.append(struct.unpack_from("<II", b, 16))
        require(cases == [(570, 9), (1184, 34), (1174, 38)], "compiler source locations")
        info[v] = dict(reserve=reserve_pc, reserve_paths=chains, integer=skip, number=number,
                       exponent=exponent, peek=peek, error=error, add=fields[817], de=de, read=read,
                       original_locations=cases, target_locations=[(570, 9), (1186, 34), (1176, 38)])

    matches = defaultdict(list)
    first = defaultdict(list)
    for v, targets in displacements.items():
        first[v+targets[0]].append(v)
    for i, (value,) in enumerate(struct.iter_unpack("<i", data[:len(data)//4*4])):
        q = ro+4*i
        for v in first.get(q+value, ()):
            result = struct.pack("<33i", *(v+d-q for d in displacements[v]))
            if data[4*i:4*i+132] == result:
                matches[v].append((q, result))
    for v, loc in info.items():
        (q, result), = matches[v]
        require(at(q, 132) == result, "dispatch bytes")
        # Compiler data order supplies a testable rule for repeated messages.
        start = data.find(msg, q-ro+132)
        require(start >= 0 and start+ro-q < 16384, "following panic message")
        loc.update(table=q, msg=start+ro, table_sha256=digest(result))
        for i in range(132):
            changed = bytearray(result)
            changed[i] ^= 1
            require(at(q, 132) != changed, "case corruption")

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        loc = info[v]
        require(a == -4, "PC addend")
        if k == 4:
            role, = [role for name, role in (("ignore_integer", "integer"), ("do_reserve", "reserve"),
                                              ("10peek_error", "peek"), ("5error", "error")) if name in n]
            return loc[role], "external "+role+" references"
        if k == 9:
            if "ignore_str" in n:
                return ignore_str, "full string-skipping helper"
            if "add_overflow" in n:
                return loc["add"], "exponent and number overflow"
            require("panicking5panic" in n, "panic symbol")
            return panic, "full panic method"
        require(k == 2, "relative datum")
        b = obj.section(ref[2])
        if len(b) == 132:
            return loc["table"], "compiler dispatch destinations"
        if b == msg:
            return loc["msg"], "first matching following diagnostic"
        require(len(b) == 24, "source Location")
        line, col = struct.unpack_from("<II", b, 16)
        return {570: loc["read"], 1184: loc["de"], 1174: loc["de"]+24}[line], "source Location array"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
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
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*5, "source alias counts")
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
                                method="Wave 2 compiler slices and full target FDEs",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=info,
                 case_offsets=displacements, table_corruptions=132*len(info), copies=data.count(msg))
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
