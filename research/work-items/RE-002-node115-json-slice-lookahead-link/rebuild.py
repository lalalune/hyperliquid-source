"""Link serde_json SliceRead lookahead in Linux x86-64 node #115."""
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
PROJECTS = {"Cargo.lock": "f301d5ae3bd54808f716019369ff5f52ffc0963e92f1346fafe9035cb30cd754",
            "Cargo.toml": "68ec3342dca8452e621c242f1278957df35dd131ec8b70c5179f302ce8c761cb",
            "src/main.rs": "fb286471b8d1065f706ae9070d9bab0733245e79739dac329e7c928c5ea1c94e"}


def build(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", "x86_64-unknown-linux-gnu", "--manifest-path", HERE / "probe/Cargo.toml",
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

    pattern = "json_slice_probe-*.json_slice_probe.*-cgu."
    units = {"reader": unit(directory, pattern+"1.rcgu.o"), "formatter": unit(directory, pattern+"0.rcgu.o")}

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

    def call(ops, p):
        i = ops[p]
        require(i.mnemonic == "call" and i.bytes[0] == 0xe8, "direct call")
        return i.operands[0].imm

    def helper(folder, sha, offset, length):
        blob = artifact("RE-002-node115-"+folder+"-link", "linked-code.bin", sha)
        b = blob[offset:offset+length]
        v, = [q for q in by_size[length] if at(q, length) == b]
        evidence.append(dict(start=v, length=length, credited=False, sha256=digest(b),
                             packet=folder, source_offset=offset))
        return slot(v)

    string = helper("serde-json-reserve", "b1fa1df3912efffd17903e01547d6a451a83ed95eaf6ac134052506330bde53b",
                    2787, 810)
    invalid = helper("json-error-tables", "9bb49cefbc26156b20623dd6082030921a778ee8c16961d0687c6c239495374c",
                     2975, 94)
    numeric = helper("json-map-reader", "c254ebc3f3afffb0f07057320c357b3005229b457e1dc2011076a65e059176b2",
                     0, 100)

    reader = units["reader"]
    fmt = units["formatter"]
    s = method(reader, 23)
    source = reader.symbol_bytes(s)
    fields = relocations(reader, s)
    require("SliceRead" in next(n for p, k, a, n in fields if p == 270), "SliceRead method")
    wave = artifact("RE-002-node115-thinlto-wave2-census", "bodies.bin",
                    "466f4a702c5536e88dda7fba08939243acb75ff0df66313f7ff84dbebb7983cf")
    require(source == wave[157039:157872], "Wave 2 compiler body")

    caller = 0x1f9d300
    ops = decode(caller)
    require(caller in by_size[422] and rip(ops[191]) == string and
            call(ops, 237) == call(ops, 268) in by_size[2554], "two enum visitor paths")
    v = call(ops, 317)
    fix = call(ops, 352)
    peek = call(ops, 135)
    require(set(seeds) == {v} and peek in by_size[102] and fix in by_size[85], "reader and fixer")
    error = call(decode(fix), 20)
    require(error in by_size[71], "shared error")
    candidates = []
    controls = defaultdict(set)
    for t in by_size[390]:
        if abs(t-v) >= 4096:
            continue
        o = decode(t)
        controls[4].add(t)
        if (call(o, 90), call(o, 316)) == (peek, error):
            candidates.append(t)
    integer, = candidates
    require(len(controls[4]) == 2, "two integer alternatives")
    placements = {v: dict(caller=caller, peek=peek, fix=fix, error=error, integer=integer)}

    # Resolve the visitor table using the complete compiler formatter,
    # including its length immediate, and the literal in the probe.
    table = reader.section(84)
    (off, kind, addend, target), = reader.rels(84)
    formatter = method(fmt, 69)
    require(table == struct.pack("<4Q", 0, 16, 8, 0) and
            (off, kind, addend, target[0]) == (24, 1, 0, formatter[0]), "visitor table")
    (off, kind, addend, ref), = fmt.rels(69)
    literal = fmt.section(ref[2])
    require((off, kind, addend, literal) == (14, 2, -4, b"variant identifier"), "visitor text")
    options = []
    for ptr, t in links.items():
        if t not in by_size[25] or at(ptr-24, 32) != table:
            continue
        controls[2].add(ptr-24)
        raw = at(t, 25)
        q = t+18+struct.unpack_from("<i", raw, 14)[0]
        if not ro <= q <= ro+len(data)-len(literal):
            continue
        if (at(q, len(literal)) == literal and
                link(t, fmt.symbol_bytes(formatter), relocations(fmt, formatter), [q]) == raw):
            options.append((ptr-24, t, q))
    vt, formatter_pc, literal_pc = options[0]
    require(len(options) == 1 and all(vt+j not in links for j in (0, 8, 16)), "one Expected vtable")
    evidence.append(dict(start=formatter_pc, length=25, credited=False, sha256=digest(at(formatter_pc, 25)),
                         source_symbol=formatter[0], source_sha256=digest(fmt.symbol_bytes(formatter)),
                         table=vt, literal_address=literal_pc, value=literal.decode()))
    placements[v].update(visitor_table=vt, visitor=formatter_pc, visitor_text=literal_pc)

    # Build 33 relative switch entries at each independently chosen
    # function address. Search the read-only data once for this placement.
    source_table = reader.section(25)
    table_refs = reader.rels(25)
    require(source_table == bytes(132) and [p for p, k, a, r in table_refs] == list(range(0, 132, 4))
            and all(k == 2 and r[2] == s[2] and not r[3] for p, k, a, r in table_refs), "dispatch fields")
    destinations = [a-p for p, k, a, r in table_refs]
    starts = {i.address for i in prior["MD"].disasm(source, 0)}
    require(all(q in starts for q in destinations), "compiler branch targets")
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
        if k == 2:
            if ref[2] == 25:
                return placements[v]["table"], "compiler case dispatch"
            require(ref[2] == 84, "visitor table section")
            return vt, "Expected table via enum formatter"
        if k == 9:
            if "parse_str" in n:
                return string, "SliceRead parser"
            if "ParserNumber" in n:
                return numeric, "ParserNumber invalid type"
            require("invalid_type" in n, "type error")
            return invalid, "type error"
        require(k == 4, "direct reader call")
        if "peek_error" in n:
            return peek, "caller lookahead error"
        if "parse_integer" in n:
            return integer, "integer by error pair"
        if "fix_position" in n:
            return fix, "caller position correction"
        require("5error" in n, "error name")
        return error, "position correction error"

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
    require([len(aliases[v]) for v in sorted(seeds)] == [1], "source alias counts")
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
                                method="external enum visitor",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 case_offsets=destinations, table_mutations=132)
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
    for name, sha in PROJECTS.items():
        require(digest((HERE / "probe" / name).read_bytes()) == sha, "pinned probe")
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        directory = args.objects or build((args.build_dir or Path(tmp) / "build").resolve())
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
