"""Link constants CGU serde methods in Linux x86-64 node #115."""
import argparse
from collections import defaultdict
import json
import mmap
import sys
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
COMPILE = runpy.run_path(str(HERE / "compile.py"))
PROJECTS = [dict(project=COMPILE["RECIPE"], recipe=COMPILE["PIN"], lock=COMPILE["LOCK"])]


def build(base, out):
    subprocess.run([sys.executable, "-B", HERE / "compile.py", "--evidence-root", base,
                    "--build-dir", out], check=True)
    return out / "target/release/deps"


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

    units = {str(i): unit(directory, f"app-*.global_constants-*.global_constants.*-cgu.{i}.rcgu.o.rcgu.o")
             for i in range(3)}
    core = unit(directory, "app-*.serde_core-*.serde_core.*-cgu.0.rcgu.o.rcgu.o")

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

    def rip(op):
        require("rip" in op.op_str and op.disp_offset+4 == op.size and
                struct.unpack("<i", op.bytes[-4:])[0] == op.disp, "RIP-relative instruction")
        return op.address+op.size+op.disp

    linked_proofs = {}

    def artifact(folder, file, sha):
        blob = (base / folder / file).read_bytes()
        require(digest(blob) == sha, "prior "+folder)
        linked_proofs[folder] = dict(file=file, sha256=sha)
        return blob

    w13 = artifact("RE-002-node115-rmp-serde-json-monomorph-census", "bodies.bin",
                   "b3a97a0f77a8103d15e5209fb5cf58b43e99dd4f6e7b1493bf7c5cdc12d3fd67")
    constants = artifact("RE-001-node115-first-party-wave4-consolidation", "bodies.bin",
                         "f02fbb196456efaff48bc67de2e6410b5758ebbcfbccdff6ee74d9e3e63c06d2")
    reader = units["1"]
    s = method(reader, 20)
    source = reader.symbol_bytes(s)
    offsets = [21387, 23012, 24107, 24492, 24790, 28684, 28823]
    for v, offset in zip(sorted(seeds), offsets, strict=True):
        row = seeds[v]
        require(row["id"] == f"node115-fp-w4-{v:x}" and
                digest(constants[offset:offset+row["length"]]) == row["source"]["body_sha256"],
                "consolidated compiler slice")
    require(w13[10329:11104] == source and
            w13[15723:15808] == units["2"].symbol_bytes(method(units["2"], 9)),
            "both Wave 13 compiler aliases")

    def helper(folder, sha, offset, length):
        blob = artifact("RE-002-node115-"+folder+"-link", "linked-code.bin", sha)
        b = blob[offset:offset+length]
        v, = [q for q in by_size[length] if at(q, length) == b]
        evidence.append(dict(start=v, length=length, credited=False, sha256=digest(b),
                             packet=folder, source_offset=offset))
        return slot(v)

    string = helper("serde-json-reserve", "b1fa1df3912efffd17903e01547d6a451a83ed95eaf6ac134052506330bde53b",
                    1470, 619)
    invalid = helper("json-error-tables", "9bb49cefbc26156b20623dd6082030921a778ee8c16961d0687c6c239495374c",
                     2975, 94)
    numeric = helper("json-map-reader", "c254ebc3f3afffb0f07057320c357b3005229b457e1dc2011076a65e059176b2",
                     0, 100)

    long_integer = helper("json-numeric", "67e58637fd07f9de777a1a11e5cc6318e60dd3a8e034b1404dcbd974fdbea118",
                          1977, 471)
    one_of = helper("json-serde-format", "8739607e8cfc5bb806343d67dd0d4f152f36de7de4714a20b89b2fcb01a6c482",
                    102, 393)

    # The four disjoint callers are identified by their compiler sections,
    # FDE lengths and all non-reference bytes. Their operands are evidence
    # only. No caller earns byte credit in this packet.
    starts = {}
    for key, section_id, anchor in (("0", 8, 0x1773070), ("0", 16, 0x1774100),
                                    ("1", 11, 0x1775f50), ("1", 41, 0x17771b0)):
        obj = units[key]
        func = method(obj, section_id)
        body = obj.symbol_bytes(func)
        fields = relocations(obj, func)
        require(anchor in by_size[len(body)], "caller extent")
        ops = decode(anchor)
        bindings = []
        for p, k, a, n in fields:
            i, = [i for off, i in ops.items() if off+i.size == p+4]
            require((a == -4 or (p, k, a) == (305, 2, 312)) and k in (2, 4, 9), "caller relocation")
            if i.bytes[0] in (0xe8, 0xe9) or (k == 2 and i.mnemonic.startswith("j")):
                require(i.mnemonic == "call" or i.mnemonic.startswith("j"), "caller branch")
                q = i.operands[0].imm-4-a
            else:
                require("rip" in i.op_str, f"bad {hex(anchor)}+{p}, {k}, {i.mnemonic} {i.op_str}")
                q = rip(i)-4-a
            sites[k, n].append((anchor, p, q))
            bindings.append(q)
        require(link(anchor, body, fields, bindings) == at(anchor, len(body)), "caller layout")
        evidence[-1].update(source_sha256=digest(body), fields=fields, bindings=bindings,
                            source_symbol=func[0])
        starts[func[0]] = anchor

    placed = {}
    for (k, n), records in sites.items():
        values = {q for v, p, q in records}
        if len(values) == 1:
            placed[k, n] = next(iter(values))

    def peer(key, idx):
        return method(units[key], idx)[0]

    number = starts[peer("1", 11)]
    integer = (frames[number]["end"]+15) & -16
    require(frames[integer]["end"]-integer == 391, "integer section placement")
    starts[peer("1", 13)] = integer
    for v, row in seeds.items():
        n = row["source_symbol"]
        require(starts.get(n, placed.get((4, n))) == v, "independent start "+hex(v))
        starts[n] = v

    def record(key, section_id, offset):
        obj = units[key]
        return next((k, n) for p, k, a, n in relocations(obj, method(obj, section_id)) if p == offset)

    def indirect(key, section_id, offset):
        return placed[record(key, section_id, offset)]

    require(indirect("1", 41, 403) == string, "external string method")
    require(indirect("1", 41, 115) in by_size[102] and indirect("1", 41, 2467) in by_size[71],
            "error pair")
    require(indirect("1", 41, 2681) == slot(links[indirect("1", 41, 2681)]) and
            indirect("1", 41, 3292) in by_size[19] and indirect("1", 41, 3314) in by_size[134],
            "shared constants helpers")
    require(indirect("1", 41, 3533) == indirect("1", 41, 3573), "unwind target")

    # Recover panic locations within the observed compiler layout. The
    # read.rs line changed between the vendor build and public source.
    location = indirect("1", 11, 811)
    read_location = indirect("1", 41, 3326)
    require(indirect("1", 11, 824) == location+24 and read_location == location+96,
            "Location array")
    location_fields = []
    for i, section_id in enumerate((52, 54, 56, 58, 60)):
        q = location+i*24
        raw = reader.section(section_id)
        require(len(raw) == 24, "Location size")
        size, line, column = struct.unpack("<QII", at(q+8, 16))
        path = at(links[q], size)
        src_line, src_column = struct.unpack_from("<II", raw, 16)
        require(column == src_column, "source column")
        if section_id == 60:
            require(path.endswith(b"/serde_json/src/read.rs") and (line, src_line) == (570, 597),
                    "read.rs witness")
        else:
            require(path.endswith(b"/serde_json/src/de.rs") and line == src_line, "de.rs witness")
        location_fields.append(dict(address=q, target_line=line, source_line=src_line, column=column,
                                    path_sha256=digest(path)))
    integer_location = location+48

    def literal(b):
        q = data.find(b)
        require(b and q >= 0 and data.find(b, q+1) == -1, "unique literal "+repr(b))
        return ro+q

    expected = {}
    for j, table_section in enumerate((62, 64)):
        table = read_location+24+32*j
        raw = reader.section(table_section)
        require(raw == at(table, 32) == struct.pack("<4Q", 0, 0, 1, 0) and
                [p for p in range(table, table+32, 8) if p in links] == [table+24],
                "Expected vtable layout")
        (off, k, addend, target), = reader.rels(table_section)
        require((off, k, addend) == (24, 1, 0), "Expected vtable relocation")
        obj, func = next((obj, func) for obj in units.values() for func in obj.syms
                         if func[0] == target[0] and func[1] == 2 and func[4] == 25)
        (p, k, a, ref), = obj.rels(func[2])
        require((p, k, a) == (14, 2, -4), "Expected formatter literal")
        if ref[2]:
            b = obj.section(ref[2])
        else:
            b, = [core.symbol_bytes(t) for t in core.syms if t[0] == ref[0] and t[4]]
        require(b == (b"variant identifier", b"unit")[j], "Expected visitor")
        w = links[table+24]
        literal_address = rip(decode(w)[11])
        require(at(literal_address, len(b)) == b, "formatter text")
        result = link(w, obj.symbol_bytes(func), relocations(obj, func), [literal_address])
        require(w in by_size[25] and result == at(w, 25), "linked Expected formatter")
        expected[table_section] = table
        evidence[-1].update(source_symbol=func[0], literal=b.decode(), table=table,
                            literal_address=literal_address)
    require(indirect("1", 41, 3407) == read_location+24+64, "end of visitor table pair")

    peek = starts[s[0]]
    placements = {peek: dict(caller=starts[peer("1", 41)])}
    controls = defaultdict(set)
    # Build 33 relative switch entries at each independently chosen
    # function address. Search the read-only data once for the exact placement.
    source_table = reader.section(22)
    table_refs = reader.rels(22)
    require(source_table == bytes(132) and [p for p, k, a, r in table_refs] == list(range(0, 132, 4))
            and all(k == 2 and r[2] == s[2] and not r[3] for p, k, a, r in table_refs), "dispatch fields")
    destinations = [a-p for p, k, a, r in table_refs]
    insn_starts = {i.address for i in prior["MD"].disasm(source, 0)}
    require(all(q in insn_starts for q in destinations), "compiler branch targets")
    matches = defaultdict(list)
    for i, (delta,) in enumerate(struct.iter_unpack("<i", data[:len(data)//4*4])):
        q = ro+4*i
        v = q+delta-destinations[0]
        if v not in placements:
            continue
        result = struct.pack("<33i", *(v+x-q for x in destinations))
        if result == data[4*i:4*i+132]:
            matches[v].append((q, result))
    for v in placements:
        (q, result), = matches[v]
        require(at(q, 132) == result, "case table")
        placements[v].update(table=q, table_sha256=digest(result))
        controls[2].add(q)
        for i in range(132):
            changed = bytearray(result)
            changed[i] ^= 1
            require(at(q, 132) != changed, "table corruption")

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC addend")
        if (k, n) in placed:
            return placed[k, n], "same symbol in disjoint compiler caller"
        if k == 4:
            return starts[n], "compiler method placement"
        if k == 9:
            if "ParserNumber" in n:
                return numeric, "ParserNumber invalid type"
            if "12invalid_type" in n:
                return invalid, "type error"
            if "OneOf" in n:
                return one_of, "serde_core OneOf display"
            require("parse_long_integer" in n, "long integer symbol")
            return long_integer, "StrRead long integer"
        require(k == 2, "relative datum")
        if obj is units["2"]:
            b = obj.symbol_bytes(ref)
            require(b.startswith(b"\x11unknown variant"), "variant literal")
            return literal(b), "unique diagnostic format"
        if ref[2] in expected:
            return expected[ref[2]], "vtable from paired visitor formatters"
        if ref[2] == 56:
            return integer_location, "de.rs panic Location"
        require(ref[2] == 22, "dispatch section")
        return placements[peek]["table"], "33-way compiler dispatch"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = controls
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
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*7, "source alias counts")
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
                                method="disjoint CGU callers and aligned number sections",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 case_offsets=destinations, table_mutations=132*len(placements),
                 locations=location_fields, visitors=expected, starts=starts, raw_prior_offsets=offsets)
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
    require(digest((HERE / "probe.lock").read_bytes()) == COMPILE["LOCK"] and
            digest((base / COMPILE["RECIPE"]).read_bytes()) == COMPILE["PIN"], "constants harness")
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
