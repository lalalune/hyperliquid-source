"""Link serde_json error and peek_error copies in Linux x86-64 node #115."""
import argparse
from collections import defaultdict
import json
import mmap
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
L = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-alloc-roles-link/rebuild.py"))
TARGET, digest, require = [L[k] for k in
    ("TARGET", "digest", "require")]
P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-randomstate-tls-link/rebuild.py"))
check_registry, link = (P[k] for k in ("check_registry", "link"))
READER = "RE-002-node115-json-read-positions-link"
PROJECTS = [
    (0, READER, "6846092839cfbd8a45dfcfbef47b4aca0a9a88442bf63fa735fc45af1355bb77"),
    (13, "rmp-serde-json-monomorph", "33242a1efdbc5f1aeb6031f04ef29de7d65bde3d3a08d8165f99703d75639811"),
]


def canonical(name):
    # Cargo cache paths can change the private LLVM promotion suffix.
    return re.sub(r"\.llvm\.[0-9]+$", "", name)


def project(base, wave, name):
    if wave == 0:
        return base / name / "probe"
    return base / f"RE-002-node115-{name}-census" / "harness"


def build(base, out):
    for wave, name, sha in PROJECTS:
        path = project(base, wave, name)
        options = [] if wave == 0 else ["--target", "x86_64-unknown-linux-gnu"]
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", *options,
                        "--manifest-path", path / "Cargo.toml", "--target-dir", out],
                       env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "x86_64-unknown-linux-gnu/release/deps"


def generate(base, directory, read_objects, image):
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

    def lib(i):
        name = f"hl_node115_rmp_json_bin-*.hl_node115_rmp_json_lib-*-cgu.{i:02d}.rcgu.o.rcgu.o"
        return unit(directory, name)

    units = {"reader": unit(read_objects, "serde_json-*-cgu.01.rcgu.o"), "drop": lib(9)}
    io, error = lib(0), lib(2)

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    def relocations(obj, func):
        return [(p, k, a, canonical(name)) for p, k, a, name in L["relocations"](obj, func)]

    evidence = []
    sites = defaultdict(list)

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
        linked_proofs[folder+'/'+file] = dict(file=file, sha256=sha)
        return blob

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
        evidence[-1].update(source_symbol=canonical(func[0]), source_sha256=digest(original), fields=fields,
                            bindings=list(refs.values()))
        return refs

    prior_code = artifact(READER, "linked-code.bin",
                          "48b92abdc0ec8a67187d39f4d4b93f970f55ceefa4311dadaf250af4b0e74ceb")
    bindings = json.loads(artifact("RE-002-node115-thinlto-external-slots-link", "bindings.json",
                                   "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"))
    externals = {(k, n): q for k, n, q in bindings["bindings"]}

    def identify(offset, length):
        code = prior_code[offset:offset+length]
        q, = [v for v in by_size[length] if at(v, length) == code]
        return q

    position = identify(619, 184)
    decode(position)
    peek = witness(identify(52, 102), "reader", 14)
    plain = witness(identify(154, 71), "reader", 44)
    require(peek[39] == plain[23] == position and peek[58] == plain[42] and peek[84] == plain[53] and
            peek[92] == plain[61] == externals[4, "_Unwind_Resume"] and peek[98] == plain[67],
            "shared error builder references")
    line = peek[65]
    n, location_line, column = struct.unpack("<QII", at(line+8, 16))
    require(0 < n < 256 and at(links[line], n).endswith(b"/serde_json/src/read.rs"), "read.rs location")

    def matches(obj, idx):
        fn = method(obj, idx)
        original = obj.symbol_bytes(fn)
        fields = relocations(obj, fn)
        dest = [externals[k, name] for p, k, a, name in fields]
        return [q for q in by_size[len(original)] if link(q, original, fields, dest) == at(q, len(original))]

    long_drops = matches(error, 1374)
    io_drops = matches(io, 417)
    require(len(long_drops) == 6 and peek[84] in long_drops, "independent ErrorCode matches")
    compact = [v for v, seed in seeds.items() if seed["length"] == 44]
    require(len(compact) == 4, "four compact error drops")
    drops = sorted(compact+long_drops)
    choices = defaultdict(set)
    choices[4].update(drops)
    placements, uses = {}, defaultdict(list)
    for v, seed in seeds.items():
        if seed["length"] == 44:
            candidates = sorted(q for q in io_drops if 0 < v-q <= 16384)
            dest = candidates[-1]
            decode(dest)
            choices[4].update(candidates)
            placements[v] = dict(drop=dest, candidates=candidates, method="nearest preceding I/O drop")
            continue
        dest, = [q for q in drops if abs(q-v) <= 393216]
        uses[dest].append(v)
        if dest in long_drops:
            decode(dest)
        placements[v] = dict(drop=dest, method="unique local ErrorCode cleanup")
    require(len(uses) == 8 and sorted(map(len, uses.values())) == [2]*7+[4], "reader groups")
    for q, group in uses.items():
        require(sum(seeds[v]["length"] == 71 for v in group)*2 == len(group), "paired error builders")

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC-relative reference")
        if (k, n) in externals:
            return externals[k, n], "external binding"
        if "drop_in_place" in n:
            rec = placements[v]
            return rec["drop"], rec["method"]
        dest, = {q for t, off, q in sites[k, n]}
        require(dest in (position, peek[58], line), "shared parser reference")
        return dest, "linked peer builder"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    for v, seed in seeds.items():
        t = units[seed["unit"]]
        s = method(t, seed["section"])
        original = t.symbol_bytes(s)
        require(seed["source_symbol"] == canonical(s[0]) and digest(original) == seed["source"]["body_sha256"] and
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
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=canonical(candidate[0]),
                                           fields=candidate_fields, same_fields=candidate_fields == fields))
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*22, "source alias counts")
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
        records.append(dict(id=row["id"], start=v, length=len(code), end=v+len(code), source_symbol=canonical(s[0]),
                            dependency=row["dependency"], source_sha256=digest(original), sha256=digest(code),
                            offset=len(linked), source_offset=len(sources), fields=fields, bindings=slots,
                            references=refs, before_raw_equal_bytes=sum(a == b for a, b in zip(original, target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            source_corruptions=len(original), section=s[2], source_candidates=len(aliases[v]),
                            unwind=unwind(v, t, s),
                            new=row["new"], start_evidence=dict(
                                method="complete FDE, compiler section and local cleanup family",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 error_drops=drops, io_drops=io_drops, groups=uses,
                 read_location=dict(start=line, line=location_line, column=column))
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
    parser.add_argument("--reader", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    for wave, name, sha in PROJECTS:
        require(digest((project(base, wave, name) / "Cargo.lock").read_bytes()) == sha, "locked project")
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        out = (args.build_dir or Path(tmp)).resolve()
        require(bool(args.objects) == bool(args.reader), "supply both compiler directories together")
        directory = args.objects or build(base, out)
        read_objects = args.reader or out / "release/deps"
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), read_objects.resolve(), image)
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
