"""Link Rust payload and I/O cleanup calls in Linux x86-64 node #115."""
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
    (13, "rmp-serde-json-monomorph", "33242a1efdbc5f1aeb6031f04ef29de7d65bde3d3a08d8165f99703d75639811"),
]


def project(base, wave, name):
    return base / f"RE-002-node115-{name}-census" / "harness"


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
    negative = {0x3f1b650: 0x40dc9d0, 0x3f219a0: 0x411bc80, 0x3f25bd0: 0x406ee60}
    require(set(negative).isdisjoint(seeds) and len(seeds) == 43, "excluded LSDA controls")
    exemplar = next(iter(seeds.values()))
    for v, caller in negative.items():
        seeds[v] = dict(exemplar, start=v, caller=caller, id=None, new=False)
    links = prior["PREV"]["relative_relocations"](image)
    omitted = {v: r["length"] for v, r in seeds.items()}
    by_size = defaultdict(list)
    for v, fr in frames.items():
        if all(fr["end"] <= t or v >= t+n for t, n in omitted.items()):
            by_size[fr["end"]-v].append(v)

    def at(v, size):
        require(all(v+size <= t or v >= t+n for t, n in omitted.items()),
                "measured interval in placement")
        return prior["read_va"](image, v, size)

    def unit(root, pattern):
        path, = root.glob(pattern)
        return prior["NAME"]["Object"](path.read_bytes())

    def lib(i):
        return unit(directory, f"hl_node115_rmp_json_bin-*.hl_node115_rmp_json_lib-*-cgu.{i:02d}.rcgu.o.rcgu.o")

    units = {"rj01": lib(1)}
    io_unit = lib(0)

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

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

    linked_proofs = {}

    def artifact(folder, file, sha):
        blob = (base / folder / file).read_bytes()
        require(digest(blob) == sha, "prior "+folder)
        linked_proofs[folder+"/"+file] = dict(file=file, sha256=sha)
        return blob

    bindings = json.loads(artifact("RE-002-node115-thinlto-external-slots-link", "bindings.json",
                                   "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"))
    externals = {(k, n): q for k, n, q in bindings["bindings"]}

    def matches(unit, idx):
        obj = io_unit if unit == "rj00" else units[unit]
        fn = method(obj, idx)
        original = obj.symbol_bytes(fn)
        fields = relocations(obj, fn)
        dest = [externals[k, name] for p, k, a, name in fields]
        hits = [q for q in by_size[len(original)] if link(q, original, fields, dest) == at(q, len(original))]
        return dict(unit=unit, section=idx, source_symbol=fn[0], length=len(original),
                    source_sha256=digest(original), fields=fields, bindings=dest, starts=hits)

    witnesses = [matches("rj00", 417)]
    io = witnesses[0]["starts"]
    require(witnesses[0]["length"] == 206 and len(io) == 77, "I/O cleanup candidates")
    choices = defaultdict(set)
    choices[4].update(io)

    def payload(v, caller):
        ops = list(decode(caller).values())
        incoming = []
        patterns = []
        for i, op in enumerate(ops):
            if op.mnemonic != "call" or op.size != 5 or op.bytes[0] != 0xe8:
                continue
            q = op.operands[0].imm
            if q == v:
                incoming.append(op.address-caller)
            if i < 3 or i+3 >= len(ops):
                continue
            before = [p.mnemonic for p in ops[i-3:i]]
            after = [p.mnemonic for p in ops[i+1:i+4]]
            if before != ["test", "je", "lea"] or after[0] not in ("mov", "movabs") or after[1:] != ["mov", "jmp"]:
                continue
            require(q in frames and q not in seeds, "disjoint payload")
            patterns.append(dict(offset=op.address-caller, destination=q,
                                 instructions=[(p.address-caller, p.mnemonic, p.op_str) for p in ops[i-3:i+4]]))
        del decoded[caller]
        require(incoming and patterns, "incoming call and payload "+hex(caller))
        q, = {p["destination"] for p in patterns}
        decode(q)
        return dict(caller=caller, incoming=incoming, sites=patterns, payload=q)

    placements = {}
    require(len(set(seed["caller"] for seed in seeds.values())) == len(seeds), "one distinct caller per FDE")
    for v, seed in seeds.items():
        rec = payload(v, seed["caller"])
        q, runner = sorted(io, key=lambda t: abs(t-v))[:2]
        require(abs(q-v) < abs(runner-v), "unique nearest I/O cleanup")
        decode(q)
        placements[v] = dict(**rec, io=q, distance=abs(q-v), next_io=runner, next_distance=abs(runner-v))
    require(len({r["payload"] for r in placements.values()}) == 46, "distinct payload destructors")

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC-relative field")
        if (k, n) in externals:
            return externals[k, n], "external binding"
        require(k == 4 and "drop_in_place" in n, "nested destructor")
        if p == 60:
            require("SDrop8" in n, "probe payload")
            return placements[v]["payload"], "unique caller pattern"
        require(p == 69 and "std..io..error..Error" in n, "I/O error")
        return placements[v]["io"], "nearest linked I/O error"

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
    require(sorted(len(aliases[v]) for v in seeds) == [1]*46, "source alias counts")
    rejected = {}
    for v in negative:
        t, s, raw, fields, slots, code = methods.pop(v)
        target = prior["read_va"](image, v, len(code))
        require(code == target, "negative control code")
        rel = {p: ref for p, k, a, ref in t.rels(t.by_name[".eh_frame"]) if k == 2}
        p, = [p for p, ref in rel.items() if ref[2] == s[2]]
        src = t.section(rel[p+9][2])
        loc = frames[v]["lsda"]
        hdr = at(loc, 4)
        require(hdr[:3] == bytes.fromhex("ffff01") and hdr[3] == 8 and len(src) == 16 and
                src[3] == 12, "different call-site table lengths")
        dst = at(loc, 4+hdr[3])
        require(src[8:] == dst[4:] and src != dst, "missing initial range")
        rejected[v] = dict(credited=False, caller=negative[v], fields=fields, linked_code=code.hex(),
                           bindings=slots, target_sha256=digest(target), lsda_va=loc,
                           source_lsda=src.hex(), target_lsda=dst.hex())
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
                                method="complete FDE, compiler section and external cleanups",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 drop_candidates=witnesses, rejected_unwind=rejected)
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
