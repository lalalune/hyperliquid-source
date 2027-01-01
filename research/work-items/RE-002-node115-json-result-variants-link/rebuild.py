"""Link JSON Result cleanup variants in Linux x86-64 node #115."""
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
    (20, "b", "686293e8b0f462122ffcc2a4ea90d6411f7555b7bda1874997776ee1847afc75"),
    (2, "w2b", "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7"),
    (3, "w3_alloy25", "e1816dc1d858037ab3d1ec08ceac4c05aa40065b36db2c2932586414fc230e22"),
    (3, "w3_revm41", "ff6f323a6e2bf2663985c0fdba04a9c8a82c5dc5c2515078928d9ac0c51034a1"),
    (3, "w3cs", "fa2716e8b57a9e785f62573ac7eb753d81cf58f9ef5a4ad2da19c75087982bda"),
    (3, "w3_matrix", "898d3b0c71e4b2cbcb06622139537647d36530a01bcbd0fb474a2e10db714a59"),
]


def project(base, wave, name):
    if wave == 20:
        return base / f"RE-005-node115-wave{wave}-serde-json-{name}-census" / "harness"
    return base / f"RE-002-node115-thinlto-wave{wave}-census" / name


def build(base, out):
    for wave, name, sha in PROJECTS:
        path = project(base, wave, name)
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                        "--target", "x86_64-unknown-linux-gnu", "--manifest-path", path / "Cargo.toml",
                        "--target-dir", out], env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "x86_64-unknown-linux-gnu/release/deps"


def generate(base, directory, sj, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    links = prior["PREV"]["relative_relocations"](image)
    omitted = {v: r["length"] for v, r in seeds.items()}
    by_size = defaultdict(list)
    for v, fr in frames.items():
        size = fr["end"] - v
        if size in (206, 242) and all(fr["end"] <= t or v >= t+n for t, n in omitted.items()):
            by_size[size].append(v)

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
        "w2b": thin("w2b", 9),
        "alloy": thin("w3_alloy25", 0),
        "alloy13": thin("w3_alloy25", 13),
        "revm": thin("w3_revm41", 0),
        "matrix": thin("w3_matrix", 6),
        "cs": thin("w3cs", 3),
        "sj": unit(sj, "hl_node115_sjb_bin-*.hl_node115_sjb_bin.*-cgu.00.rcgu.o")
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

    def matches(unit, idx):
        obj = units[unit]
        fn = method(obj, idx)
        original = obj.symbol_bytes(fn)
        fields = relocations(obj, fn)
        dest = [externals[k, name] for p, k, a, name in fields]
        hits = [q for q in by_size[len(original)] if link(q, original, fields, dest) == at(q, len(original))]
        return dict(unit=unit, section=idx, source_symbol=fn[0], length=len(original),
                    source_sha256=digest(original), fields=fields, bindings=dest, starts=hits)

    witnesses = [matches("alloy13", 248), matches("alloy", 409)]
    io, errors = [w["starts"] for w in witnesses]
    require([w["length"] for w in witnesses] == [206, 242] and len(io) == 77
            and len(errors) == 6, "full cleanup witnesses")
    choices = defaultdict(set)
    choices[4].update(io+errors)

    def pick(length, before, after):
        if length in (89, 127):
            return before[-2:] == ["mov", "lea"] and after[:3] == ["mov", "call", "call"]
        if length == 198:
            return before[-2:] == ["mov", "mov"] and after[:3] == ["cmp", "jne", "cmp"]
        branch = before[-3:] == ["test", "je", "lea"]
        address = before[-3:] == ["jmp", "lea", "mov"]
        if length == 131:
            return (branch and after[1:3] == ["mov", "jmp"]) or (
                address and after[:3] == ["mov", "jmp", "lea"])
        require(length in (83, 85, 93), "unknown cleanup shape")
        return (len(before) == 4 and before[0] in ("jmp", "ret") and branch
                and len(after) > 0 and after[0] in ("mov", "movabs")
                and "cmp" in after[:3] and "jne" in after[:4]
                and ("jmp" in after or before[0] == "ret")) or (
            address and after[:3] == ["mov", "mov", "call"])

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
            before = [p.mnemonic for p in ops[max(0, i-4):i]]
            after = [p.mnemonic for p in ops[i+1:i+6]]
            if q not in frames or not pick(seeds[v]["length"], before, after):
                continue
            require(q not in seeds, "disjoint payload")
            patterns.append(dict(offset=op.address-caller, destination=q,
                                 instructions=[(p.address-caller, p.mnemonic, p.op_str)
                                               for p in ops[max(0, i-4):i+6]]))
        del decoded[caller]
        require(incoming and patterns, "incoming call and payload "+hex(caller))
        q, = {p["destination"] for p in patterns}
        decode(q)
        return dict(caller=caller, incoming=incoming, sites=patterns, payload=q)

    placements = {}
    require(len(set(seed["caller"] for seed in seeds.values())) == len(seeds), "one caller per FDE")
    for v, seed in seeds.items():
        rec = payload(v, seed["caller"])
        candidates = io if seed["length"] in (127, 131) else errors
        q, runner = sorted(candidates, key=lambda t: abs(t-v))[:2]
        require(abs(q-v) < abs(runner-v), "unique nearest error cleanup")
        decode(q)
        placements[v] = dict(**rec, error=q, distance=abs(q-v), next_error=runner, next_distance=abs(runner-v))
    require(len({r["payload"] for r in placements.values()}) == 130, "distinct payload helpers")

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC-relative field")
        if (k, n) in externals:
            return externals[k, n], "external binding"
        require(k == 4, "direct helper")
        length = seeds[v]["length"]
        label = "std..io..error..Error" if length in (127, 131) else "serde_json..error..ErrorCode"
        if label in n:
            return placements[v]["error"], "nearest linked error cleanup"
        require(p == {83: 52, 85: 54, 89: 58, 93: 62, 127: 64, 131: 68, 198: 151}[length], "payload field")
        return placements[v]["payload"], "unique caller pattern"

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
            {89: 43, 50: 26, 1: 26, 115: 18, 36: 16, 475: 12, 145: 11, 2: 3}, "source alias counts")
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
                                method="complete FDE, compiler section and external cleanups",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 drop_candidates=witnesses)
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
    parser.add_argument("--sj", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    for wave, name, sha in PROJECTS:
        require(digest((project(base, wave, name) / "Cargo.lock").read_bytes()) == sha, "locked project")
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        require(bool(args.objects) == bool(args.sj), "supply both compiler directories together")
        directory = args.objects or build(base, (args.build_dir or Path(tmp)).resolve())
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), (args.sj or directory).resolve(), image)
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
