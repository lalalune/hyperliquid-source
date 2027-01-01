"""Link MessagePack Result cleanup with JSON probe layouts in Linux x86-64 node #115."""
import argparse
from collections import Counter, defaultdict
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
    (3, "w3_matrix", "898d3b0c71e4b2cbcb06622139537647d36530a01bcbd0fb474a2e10db714a59"),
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
    omitted = {v: r["length"] for v, r in seeds.items()}
    def at(v, size):
        require(all(v+size <= t or v >= t+n for t, n in omitted.items()),
                "measured interval in placement")
        return prior["read_va"](image, v, size)

    def unit(root, pattern):
        path, = root.glob(pattern)
        return prior["NAME"]["Object"](path.read_bytes())

    def thin(name, number):
        return unit(directory, f"thinlto_{name}-*.thinlto_{name}.*-cgu.{number:02d}.rcgu.o")

    units = {"matrix": thin("w3_matrix", 1), "http": thin("w5_serde_http", 0)}
    by_size = defaultdict(list)
    for v, fr in frames.items():
        if fr["end"]-v == 206 and all(fr["end"] <= t or v >= t+n for t, n in omitted.items()):
            by_size[206].append(v)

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
        obj = units[unit]
        fn = method(obj, idx)
        original = obj.symbol_bytes(fn)
        fields = relocations(obj, fn)
        dest = [externals[k, name] for p, k, a, name in fields]
        hits = [q for q in by_size[len(original)] if link(q, original, fields, dest) == at(q, len(original))]
        return dict(unit=unit, section=idx, source_symbol=fn[0], length=len(original),
                    source_sha256=digest(original), fields=fields, bindings=dest, starts=hits)

    witnesses = [matches("matrix", 4563), matches("http", 192)]
    io = witnesses[0]["starts"]
    require(len(io) == 77 and witnesses[1]["starts"] == io, "I/O destructor candidates")
    placements = {}
    choices = defaultdict(set)
    choices[4].update(io)

    # Each compiler jump-table operand references its own function section.
    layouts = {}
    possible = defaultdict(list)
    for v, seed in seeds.items():
        obj = units[seed["unit"]]
        idx = seed["section"]
        table, = [s[2] for p, k, a, s in obj.rels(idx) if k == 2]
        raw = obj.section(table)
        require(raw == bytes(28), "seven zero compiler operands")
        fields = []
        for p, k, a, ref in obj.rels(table):
            require(ref[2] == idx and p == len(fields)*4 and k == 2, "table geometry")
            fields.append((p, k, a))
        require(len(fields) == 7, "table fields")
        layouts[v] = dict(section=table, fields=fields)
        possible[v+fields[0][2]].append(v)

    # The pinned ELF .rodata section spans [0x430400, 0xb9ea40).
    base_ro = 0x430400
    ro = at(base_ro, 0x76e640)
    tables = defaultdict(list)
    for i, (delta,) in enumerate(struct.iter_unpack("<i", ro)):
        addr = base_ro + 4*i
        for v in possible.get(addr+delta, ()):
            fields = layouts[v]["fields"]
            values = [v+a-addr-p for p, k, a in fields]
            code = struct.pack("<7i", *values)
            if code == ro[4*i:4*i+28]:
                tables[v].append(dict(address=addr, linked=code.hex(),
                                      destinations=[q+addr for q in values]))

    require(len(set(r["caller"] for r in seeds.values())) == len(seeds), "distinct callers")
    for v, seed in seeds.items():
        table, = tables[v]
        require(all(v <= t < frames[v]["end"] for t in table["destinations"]), "within function")
        caller = seed["caller"]
        ops = list(decode(caller).values())
        incoming = []
        patterns = []
        totals = Counter()
        for i, op in enumerate(ops):
            if op.bytes[0] not in (0xe8, 0xe9) or op.size != 5:
                continue
            q = op.operands[0].imm
            if q == v:
                incoming.append(op.address-caller)
            if q not in frames:
                continue
            totals[q] += 1
            before = [p.mnemonic for p in ops[max(0, i-4):i]]
            after = [p.mnemonic for p in ops[i+1:i+5]]
            if before[-3:] != ["mov", "mov", "lea"] or after not in (
                    ["jmp", "movzx", "movzx", "test"], ["jmp", "mov", "mov", "cmp"]):
                continue
            patterns.append(dict(offset=op.address-caller, destination=q,
                                 instructions=[(p.address-caller, p.mnemonic, p.op_str) for p in ops[i-4:i+5]]))
        require(incoming and patterns, "incoming call and cleanup site")
        for row in patterns:
            row["count"] = totals[row["destination"]]
        payload, = {row["destination"] for row in patterns if row["count"] >= 3}
        decode(payload)
        q, runner = sorted(io, key=lambda t: abs(t-v))[:2]
        require(abs(q-v) < abs(runner-v), "unique nearest I/O cleanup")
        decode(q)
        placements[v] = dict(caller=caller, incoming=incoming, sites=patterns, payload=payload,
                             io=q, distance=abs(q-v), next_io=runner, next_distance=abs(runner-v),
                             table=dict(**layouts[v], **table))
        choices[4].update(p["destination"] for p in patterns)
    require(len({r["payload"] for r in placements.values()}) == 18, "distinct helpers")

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC-relative field")
        if k == 2:
            require(ref[2] == placements[v]["table"]["section"], "jump table section")
            return placements[v]["table"]["address"], "unique seven-entry table"
        if (k, n) in externals:
            return externals[k, n], "external binding"
        require(k == 4, "direct helper")
        if "std..io..error..Error" in n:
            return placements[v]["io"], "nearest fully linked I/O cleanup"
        require(p in (13, 47), "payload helper")
        return placements[v]["payload"], "repeated caller cleanup"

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
        key = seed["source_symbol"]
        if key in aliases:
            continue
        for name, o in sorted(units.items()):
            for candidate in o.syms:
                if candidate[1] == 2 and candidate[2] and candidate[4] == len(original) and o.symbol_bytes(candidate) == original:
                    candidate_fields = relocations(o, candidate)
                    require([(p, k, a) for p, k, a, n in candidate_fields] ==
                            [(p, k, a) for p, k, a, n in fields], "alias geometry")
                    aliases[key].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           fields=candidate_fields, same_fields=candidate_fields == fields))
    require(Counter(len(aliases[s["source_symbol"]]) for s in seeds.values()) ==
            {40: 24, 1: 3}, "source alias counts")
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
                            source_corruptions=len(original), section=s[2], source_candidates=len(aliases[s[0]]),
                            unwind=unwind(v, t, s),
                            new=row["new"], start_evidence=dict(
                                method="complete FDE, compiler section and external caller",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements, drop_candidates=witnesses)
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
