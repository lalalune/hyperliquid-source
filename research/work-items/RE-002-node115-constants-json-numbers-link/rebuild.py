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
RECIPE = HERE.parent / "RE-002-node115-constants-json-errors-link"
COMPILE = runpy.run_path(str(RECIPE / "compile.py"))
PROJECTS = [dict(project=COMPILE["RECIPE"], recipe=COMPILE["PIN"], lock=COMPILE["LOCK"])]


def build(base, out):
    subprocess.run([sys.executable, "-B", RECIPE / "compile.py", "--evidence-root", base,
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
        path, = sorted(root.glob(pattern))
        return prior["NAME"]["Object"](path.read_bytes())

    units = {str(i): unit(directory, f"app-*.global_constants-*.global_constants.*-cgu.{i}.rcgu.o.rcgu.o")
             for i in range(3)}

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
    offsets = [20553, 21778, 22364]
    for v, offset, prior_offset in zip(sorted(seeds), offsets, (8261, 9095, 9681), strict=True):
        row = seeds[v]
        body = constants[offset:offset+row["length"]]
        require(row["id"] == f"node115-fp-w4-{v:x}" and
                digest(body) == row["source"]["body_sha256"] and
                body == w13[prior_offset:prior_offset+len(body)], "both prior compiler slices")

    numeric = artifact("RE-002-node115-json-numeric-link", "linked-code.bin",
                       "67e58637fd07f9de777a1a11e5cc6318e60dd3a8e034b1404dcbd974fdbea118")

    def helper(offset, length):
        body = numeric[offset:offset+length]
        start, = [u for u in by_size[length] if at(u, length) == body]
        decode(start)
        evidence[-1].update(source_offset=offset, packet="json-numeric")
        return start

    exponent, decimal, overflow = helper(1329, 648), helper(2448, 339), helper(2787, 167)
    exponent_fields = relocations(reader, method(reader, 17))
    original = reader.symbol_bytes(method(reader, 17))
    bindings = [exponent+p-a+struct.unpack("<i", at(exponent+p, 4))[0] for p, k, a, n in exponent_fields]
    require(link(exponent, original, exponent_fields, bindings) == at(exponent, 648), "shared exponent")
    shared = {p: q for (p, k, a, n), q in zip(exponent_fields, bindings, strict=True)}
    require(shared[510] == shared[551] and shared[595] == slot(overflow) and
            shared[631] == shared[644], "shared helpers")
    pow10 = b"".join(struct.pack("<d", float("1e"+str(i))) for i in range(309))
    require(at(links[shared[401]], len(pow10)) == pow10, "309 exact powers")
    constants_by_value = {}
    for p, k, a, ref in reader.rels(17):
        if p in (286, 294, 334, 460):
            length = 8 if p == 334 else 16
            original = reader.section(ref[2])[ref[3]:ref[3]+length]
            require(at(shared[p], length) == original, "external literal")
            constants_by_value[original] = shared[p]

    # deserialize_struct is outside all measured intervals. Require the
    # complete compiler form and collect its external references.
    starts = {}
    for key, section_id, anchor in (("1", 41, 0x17771b0),):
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

    def record(key, section_id, offset):
        obj = units[key]
        return next((k, n) for p, k, a, n in relocations(obj, method(obj, section_id)) if p == offset)

    def indirect(key, section_id, offset):
        return placed[record(key, section_id, offset)]

    skip = indirect("1", 41, 1202)
    reader_peek = indirect("1", 41, 2970)
    require(frames[skip]["end"]-skip == 586 and reader_peek in by_size[775], "parser anchors")
    prev = {((r["end"]+15) & -16): v for v, r in frames.items() if skip-2048 <= v < skip}
    integer = prev[skip]
    number = prev[integer]
    exp = (frames[skip]["end"]+15) & -16
    require(frames[integer]["end"]-integer == 391 and (frames[exp]["end"]+15) & -16 == reader_peek,
            "aligned compiler sections")
    for section_id, start in ((11, number), (15, skip), (17, exp)):
        n = method(reader, section_id)[0]
        require(seeds[start]["source_symbol"] == n, "start by compiler order")
        starts[n] = start
    require(indirect("1", 41, 115) in by_size[102] and indirect("1", 41, 2467) in by_size[71],
            "peek and error")
    require(indirect("1", 41, 3332) == shared[631], "shared add overflow")
    location = indirect("1", 41, 3346)
    read_location = indirect("1", 41, 3326)
    require(indirect("1", 41, 3457) == location+24 and read_location == location+144, "location anchors")
    location_fields = []
    for i, section_id in enumerate((48, 50, 52, 54, 56, 58, 60)):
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
    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC addend")
        if (k, n) in placed:
            return placed[k, n], "shared external deserializer reference"
        if k == 4:
            require(n == method(reader, 17)[0], "exponent method")
            return starts[n], "aligned exponent preceding lookahead"
        if k == 9:
            if "parse_decimal_overflow" in n:
                return slot(decimal), "decimal overflow GOT"
            if "parse_exponent_overflow" in n:
                return slot(overflow), "exponent overflow GOT"
            if "POW10" in n:
                return shared[401], "309 powers of ten"
            require("panic_const_mul_overflow" in n, "multiplication panic")
            return shared[618], "external exponent multiplication"
        require(k == 2, "relative datum")
        if ref[2] in (52, 54, 58):
            return location+12*(ref[2]-48), "compiler source location"
        length = 8 if ref[2] == 10 else 16
        b = obj.section(ref[2])[ref[3]:ref[3]+length]
        return constants_by_value[b], "shared numeric literal"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = defaultdict(set)
    choices[2].update(row["address"] for row in location_fields)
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
                            unwind=unwind(v, t, s),
                            new=row["new"], start_evidence=dict(
                                method="disjoint CGU callers and aligned number sections",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, shared_exponent=shared,
                 powers_sha256=digest(pow10), locations=location_fields, starts=starts, raw_prior_offsets=offsets)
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
    require(digest((RECIPE / "probe.lock").read_bytes()) == COMPILE["LOCK"] and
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
