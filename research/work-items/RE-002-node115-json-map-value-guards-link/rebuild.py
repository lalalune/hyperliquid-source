"""Link JSON map and bucket cleanup guards in Linux x86-64 node #115."""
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
    (2, "w2b", "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7"),
    (3, "w3_alloy25", "e1816dc1d858037ab3d1ec08ceac4c05aa40065b36db2c2932586414fc230e22"),
    (3, "w3_revm41", "ff6f323a6e2bf2663985c0fdba04a9c8a82c5dc5c2515078928d9ac0c51034a1"),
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

    units = {
        "matrix": thin("w3_matrix", 1), "http02": thin("w5_serde_http", 2),
        "http13": thin("w5_serde_http", 13), "alloy05": thin("w3_alloy25", 5),
        "alloy15": thin("w3_alloy25", 15), "revm": thin("w3_revm41", 11), "w2b": thin("w2b", 5)
    }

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

    previous = "RE-002-node115-json-recursive-cleanups-link"
    report = json.loads(artifact(previous, "linked-comparison.json",
                                 "1a79c4619f8e3ddafe783a1306892b19ac3f82b6ed90e2be1420f420682bcffd"))
    code = artifact(previous, "linked-code.bin", "0c6b51c4c78c75a644df9e009998fe88f32859e1e97c132e4e5d29e96c7b70e6")
    prior_slice, = [r for r in report["records"] if r["length"] == 411]
    start, off = prior_slice["start"], prior_slice["offset"]
    require(code[off:off+411] == at(start, 411), "earlier slice cleanup")
    choices = defaultdict(set)
    placements = {}

    def transfers(v):
        return {p: op.operands[0].imm for p, op in decode(v).items()
                if op.bytes[0] in (0xe8, 0xe9) and op.size == 5 and op.operands[0].imm in frames}

    def extent(v):
        return frames[v]["end"]-v

    def select(calls, size):
        t, = {q for q in calls.values() if extent(q) == size}
        return t

    vector = []
    for v, row in seeds.items():
        caller = row["caller"]
        calls = transfers(caller)
        incoming = [p for p, t in calls.items() if t == v]
        require(incoming, "direct call to method "+hex(v))
        length = row["length"]
        counts = Counter(calls.values())
        notes = {}
        if length == 171:
            first, payload, again, tail = calls.values()
            require(first == again and extent(first) == 938 and tail == v, "dying_next and payload")
            slots = {25: first, 87: payload, 98: again}
        elif length == 56:
            site, = incoming
            slots = {52: calls[site-11]}
        elif length == 81:
            first = select(calls, 220)
            payload, = [t for t, count in counts.items() if count == 3]
            require(counts[first] == 2, "map iterator")
            slots = {23: first, 47: payload, 63: payload}
        elif length == 134:
            payload, second, tail = list(calls.values())[-3:]
            require((extent(payload), extent(second), tail) == (273, 205, v), "map serializer")
            slots = {48: payload, 56: second}
        elif length == 240:
            require(extent(caller) == 537 and incoming == [394], "recursive Value")
            slots = {59: caller, 169: caller}
        elif length == 194:
            inner = select(calls, 650)
            value = select(transfers(inner), 192)
            shared = select(transfers(value), 273)
            require(extent(caller) == 300 and len(incoming) == 2 and
                    list(transfers(inner).values()).count(v) == 3 and
                    list(transfers(value).values()).count(shared) == 2 and
                    list(transfers(start).values()).count(shared) == 3, "recursive bucket and slice")
            notes = dict(related=[inner, value, shared], previous_slice=start)
            slots = {93: start, 151: caller}
        else:
            require(length == 92, "vector cleanup")
            if extent(caller) == 1417:
                helper = select(calls, 164)
                child = select(calls, 459)
                common = select(transfers(child), 103)
                require(counts[helper] == 3 and common in transfers(helper).values(), "shared vector cleanup")
                notes = dict(related=[child, common])
                vector.append(helper)
            if extent(caller) == 337:
                helper = select(calls, 909)
                require(list(calls.values())[-2:] == [helper, v], "vector pair")
                vector.append(helper)
            slots = {}
        placements[v] = dict(caller=caller, incoming=incoming, calls=calls, fields=slots, **notes)

    require(len(set(vector)) == 2 and len({p["caller"] for p in placements.values()}) == len(seeds),
            "independent vector anchors and callers")
    for v, placement in placements.items():
        fields = placement["fields"]
        if not fields:
            primary, other = sorted(vector, key=lambda t: abs(t-v))
            require(abs(primary-v) < abs(other-v), "unique nearer vector helper")
            fields[20] = primary
            placement.update(distance=abs(primary-v), alternate=other, alternate_distance=abs(other-v))
        for t in fields.values():
            decode(t)

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC-relative field")
        if (k, n) in externals:
            return externals[k, n], "external binding"
        require(k == 4, "direct helper")
        return placements[v]["fields"][p], "caller and related method"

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
            {1: 21}, "source alias counts")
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
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements)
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
