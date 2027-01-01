"""Link serde_json error position helpers in Linux x86-64 node #115."""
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
        "fix": unit(directory, "thinlto_w5_serde_http-*.thinlto_w5_serde_http.*-cgu.14.rcgu.o"),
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

    fix, reader = units["fix"], units["reader"]
    s = method(fix, 163)
    source = fix.symbol_bytes(s)
    fields = relocations(fix, s)
    linked_proofs = {}

    def artifact(folder, file, sha):
        blob = (base / folder / file).read_bytes()
        require(digest(blob) == sha, "prior "+folder)
        linked_proofs[folder] = dict(file=file, sha256=sha)
        return blob

    # The existing Wave 13 and Wave 20 registry records refer to two
    # independent slices. Keep both and compare them to this Wave 5 build.
    w13 = artifact("RE-002-node115-rmp-serde-json-monomorph-census", "bodies.bin",
                   "b3a97a0f77a8103d15e5209fb5cf58b43e99dd4f6e7b1493bf7c5cdc12d3fd67")
    w20 = artifact("RE-005-node115-wave20-serde-json-b-census", "bodies.bin",
                   "5d6ee26e1680d616f9b84373b1e68d5e0b8159f8ccd1a3651ae61b335d58b5d0")
    constants = artifact("RE-001-node115-first-party-wave4-consolidation", "bodies.bin",
                         "f02fbb196456efaff48bc67de2e6410b5758ebbcfbccdff6ee74d9e3e63c06d2")
    require(w13[15723:15808] == w20[35699:35784] == constants[28823:28908] == source,
            "all four compiler slices")
    require(len(seeds) == 7 and sum(r["id"].startswith("node115-rmp-json-w13-")
                                    for r in seeds.values()) == 6
            and seeds[0x2cf8390]["id"] == "node115-w20-serde-json-b-2cf8390", "registered roles")
    syntax_code = artifact("RE-002-node115-serde-json-helper-link", "linked-code.bin",
                           "a0e93a63294416d45366c25a0e9e58b390a43ec21cf151f168b18cf684b7ac63")
    pos_code = artifact("RE-002-node115-json-read-positions-link", "linked-code.bin",
                        "48b92abdc0ec8a67187d39f4d4b93f970f55ceefa4311dadaf250af4b0e74ceb")
    pos, = [v for v in by_size[184] if at(v, 184) == pos_code[619:803]]
    syn, = [v for v in by_size[121] if at(v, 121) == syntax_code[19697:19818]]
    syntax = slot(syn)
    for v in (pos, syn):
        b = at(v, frames[v]["end"]-v)
        evidence.append(dict(start=v, length=len(b), sha256=digest(b), credited=False))

    visitor = decode(0x158f890)
    free, unwind = rip(visitor[283]), call(visitor, 435)
    require(free == rip(visitor[426]) and links[free] in by_size[165] and at(unwind, 2) == b"\xff\x25",
            "hex visitor cleanup")
    consumer = decode(0x157af30)
    require(rip(consumer[107]) == rip(consumer[555]) == free and call(consumer, 4063) == unwind,
            "independent cleanup sites")

    # In both compiler specializations the reader's two later calls
    # name the same error builder and fix_position pair.
    pairings = []
    for j, k in ((466, 163), (462, 166)):
        read_sym, fix_sym = method(reader, j), method(fix, k)
        raw = reader.symbol_bytes(read_sym)
        refs = {p: n for p, kind, a, n in relocations(reader, read_sym)}
        require(raw == constants[23012:23787] and refs[754] == fix_sym[0] and
                refs[561] == relocations(fix, fix_sym)[0][3], "paired compiler calls")
        pairings.append(dict(reader=read_sym[0], builder=refs[561], fixer=refs[754]))
    read_sym = method(reader, 466)
    read_src = reader.symbol_bytes(read_sym)
    read_fields = relocations(reader, read_sym)
    placements = {}

    def assign(caller, correction, builder):
        require(correction not in placements and builder in by_size[71], "unique error helper")
        ops = decode(builder)
        require(call(ops, 22) == pos and ops[40].mnemonic == "jmp" and rip(ops[40]) == syntax
                and call(ops, 60) == unwind and links[rip(ops[65])] in by_size[20],
                "position, syntax and cleanup")
        placements[correction] = dict(anchor=caller, builder=builder, cleanup=call(ops, 52),
                                      position=pos, syntax=syntax)

    for t in (0x15763b0, 0x17006b0, 0x1776910, 0x1d76fd0, 0x3ef2ab0, 0x477a400, 0x525a070):
        require(t in by_size[len(read_src)], "external peek extent")
        b = at(t, len(read_src))
        operands = [t+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, n in read_fields]
        require(link(t, read_src, read_fields, operands) == b, "complete external peek")
        refs = {item[0]: q for item, q in zip(read_fields, operands, strict=True)}
        require(refs[606] == refs[710] and refs[743] in by_size[102], "parser pair")
        evidence.append(dict(start=t, length=len(b), source_sha256=digest(read_src),
                             fields=read_fields, bindings=operands, sha256=digest(b), credited=False))
        assign(t, refs[754], refs[561])

    # A second reader has extra fields. Its two integer sites, shared
    # error ABI and final peek/fix pair distinguish it from the first.
    t = 0x1d76c80
    ops = decode(t)
    require(t in by_size[833] and call(ops, 596) == call(ops, 753)
            and call(ops, 795) in by_size[102] and rip(ops[522]) == refs[540]
            and rip(ops[713]) == refs[668], "second reader family")
    assign(t, call(ops, 806), call(ops, 547))

    # Check the constants compilation unit separately. No registry
    # replacement or new credit for this external comparison.
    witness = 0x1778060
    require(placements.keys() == set(seeds) | {witness}, "selected fixers")
    direct = placements[witness]["builder"]
    same = decode(0x1776f50)
    require(call(same, 226) == direct and call(same, 274) == witness, "second constants caller")
    trial = link(witness, source, fields, [direct, free, free, unwind])
    require(witness in by_size[85] and trial == at(witness, 85), "constants copy")
    evidence.append(dict(start=witness, length=85, source_symbol=s[0], source_sha256=digest(source),
                         sha256=digest(trial), bindings=[direct, free, free, unwind], fields=fields,
                         credited=False, registry_id="node115-fp-w4-1778060"))

    def resolve(v, obj, field, r):
        p, k, a, n = field
        require(a == -4, "PC field")
        if k == 9:
            require(n == "_rjem_sdallocx", "deallocator")
            return free, "external deallocation"
        if k == 4 and n == "_Unwind_Resume":
            return unwind, "cleanup PLT"
        require(k == 4 and "Deserializer" in n and "5error" in n, "error method")
        return placements[v]["builder"], "same caller as fix_position"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    choices = defaultdict(set)
    choices[4].update(item["builder"] for item in placements.values())
    choices[9].update((syntax, rip(consumer[4030])))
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
    require([len(aliases[v]) for v in sorted(seeds)] == [2]*7, "source alias counts")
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
                                method="correlated external parser calls",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 deallocator=free, unwind=unwind, compiler_pairs=pairings)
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
