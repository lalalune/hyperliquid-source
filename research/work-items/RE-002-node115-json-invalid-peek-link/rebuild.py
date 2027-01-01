"""Link serde_json invalid input probes in Linux x86-64 node #115."""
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
        "reader": unit(directory, "thinlto_w5_serde_http-*.thinlto_w5_serde_http.*-cgu.01.rcgu.o"),
    }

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

    def rip(op):
        require("rip" in op.op_str and op.disp_size == 4, "RIP-relative instruction")
        return op.address+op.size+op.disp

    def call(ops, p):
        i = ops[p]
        require(i.mnemonic == "call" and i.bytes[0] == 0xe8, "direct call")
        return i.operands[0].imm

    reader = units["reader"]
    s = method(reader, 462)
    source = reader.symbol_bytes(s)
    fields = relocations(reader, s)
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
    require(len(seeds) == 6 and w13[10329:11104] == source == constants[23012:23787],
            "three matching compiler inputs")
    require("StrRead" in next(n for p, k, a, n in fields if p == 274), "StrRead method")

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

    placements = {}
    controls = defaultdict(set)

    def integer(v, position, error=None):
        # Inspect both integer implementations. One compiler region
        # contains two candidate 390-byte methods, distinguished by the
        # 102-byte peek error and 71-byte error references.
        options = []
        for size, pp, ep in ((390, 90, 316), (391, 91, 323)):
            for f in by_size[size]:
                if abs(f-v) > 16384:
                    continue
                o = decode(f)
                a, b = call(o, pp), call(o, ep)
                require(a in by_size[102] and b in by_size[71], "integer method")
                controls[4].update((a, b, f))
                if a == position and error in (None, b):
                    options.append((f, b))
        result, = options
        return result

    for w in (0x1591390, 0x1776f50, 0x1e3e7c0, 0x4124f20, 0x525fae0):
        ops = decode(w)
        require(w in by_size[298], "unit variant")
        position, error, v, fix = [call(ops, p) for p in (98, 226, 263, 274)]
        parser, _ = integer(v, position, error)
        placements[v] = dict(caller=w, position=position, error=error, parser=parser, fix=fix)
    for w in (0x1705bc0, 0x477abb0):
        ops = decode(w)
        require(w in by_size[389] and rip(ops[282]) == invalid, "number visitor")
        position, v, fix = [call(ops, p) for p in (102, 317, 331)]
        parser, error = integer(v, position)
        require(call(ops, 150) == call(ops, 205) == parser, "both integer calls")
        placements[v] = dict(caller=w, position=position, error=error, parser=parser, fix=fix)
    witness = 0x1776910
    require(placements.keys() == set(seeds) | {witness}, "reader roles")
    for v, row in placements.items():
        require(frames[v]["end"]-v == 775 and row["fix"] in by_size[85], "reader and fixer extents")
        controls[4].add(row["fix"])

    # Build 33 relative switch entries at each independently chosen
    # function address. Search the read-only data once for all seven.
    source_table = reader.section(464)
    table_refs = reader.rels(464)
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

    def resolve(v, obj, field, r):
        p, k, a, name = field
        row = placements[v]
        require(a == -4, "PC addend")
        if k == 9:
            if "9parse_str" in name:
                return string, "StrRead parser"
            if "ParserNumber" in name:
                return numeric, "ParserNumber"
            require("12invalid_type" in name, "type error")
            return invalid, "type error"
        if k == 2:
            require(r[2] == 464, "case table section")
            return row["table"], "33-way compiler dispatch"
        require(k == 4, "reader helper")
        if "10peek_error" in name:
            return row["position"], "shared peek error"
        if "5error" in name and "Deserializer" in name:
            return row["error"], "integer error"
        if "13parse_integer" in name:
            return row["parser"], "integer method by error pair"
        require("12fix_position" in name, "fixer name")
        return row["fix"], "visitor position correction"

    refs = [resolve(witness, reader, f, r[3])[0] for f, r in zip(fields, reader.rels(s[2]), strict=True)]
    code = link(witness, source, fields, refs)
    require(code == at(witness, len(code)), "constants reader")
    evidence.append(dict(start=witness, length=len(code), sha256=digest(code), credited=False,
                         source_symbol=s[0], source_sha256=digest(source), fields=fields, bindings=refs,
                         registry_id="node115-fp-w4-1776910"))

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
    require([len(aliases[v]) for v in sorted(seeds)] == [2]*6, "source alias counts")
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
                                method="variant and number visitor callers",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 case_offsets=destinations, table_mutations=132*len(placements))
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
