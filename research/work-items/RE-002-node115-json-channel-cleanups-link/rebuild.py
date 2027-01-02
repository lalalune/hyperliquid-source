"""Link independently enumerated channel and vector cleanup variants in Linux x86-64 node #115."""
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
    (2, "w2a", "1bb8bb0c0f674ca880451052cbc2d9a81b643ad0f38324dca4d93e1b38b5c0a8"),
    (3, "w3_alloy25", "e1816dc1d858037ab3d1ec08ceac4c05aa40065b36db2c2932586414fc230e22"),
    (3, "w3_revm41", "ff6f323a6e2bf2663985c0fdba04a9c8a82c5dc5c2515078928d9ac0c51034a1"),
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
        path, = sorted(root.glob(pattern))
        return prior["NAME"]["Object"](path.read_bytes())

    def thin(name, number):
        return unit(directory, f"thinlto_{name}-*.thinlto_{name}.*-cgu.{number:02d}.rcgu.o")

    units = {"w2a": thin("w2a", 9), "alloy": thin("w3_alloy25", 3), "revm": thin("w3_revm41", 0),
             "sender": thin("w3_revm41", 13)}

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    evidence = []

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

    choices = defaultdict(set)

    # Bounded disjoint caller families, grouped by probe extent. No candidate
    # site, helper entry or GOT target may lie in the measured intervals.
    sizes = {80: (137, 445, 451), 86: (102, 108, 168, 200, 447, 453, 475),
             181: (197, 206, 232, 297, 316)}
    pool = {n: defaultdict(list) for n in sizes}
    counts = Counter()

    def references(caller, n, code):
        ops = list(prior["MD"].disasm(code, caller))
        for i, op in enumerate(ops):
            if op.mnemonic != "call" or op.size != 5 or op.bytes[0] != 0xe8:
                continue
            q = op.operands[0].imm
            if q not in frames or q in seeds:
                continue
            after = [p.mnemonic for p in ops[i+1:i+9]]
            if n == 80 and after[:4] != ["mov", "lock dec", "jne", "mov"]:
                continue
            if n == 86 and after[:4] not in (["mov", "test", "je", "mov"],
                                             ["test", "je", "mov", "shl"],
                                             ["test", "je", "mov", "imul"]):
                continue
            if n == 181 and after[:5] != ["mov", "nop", "mov", "or", "lock cmpxchg"]:
                continue
            tail = ops[i+1:i+(42 if n == 181 else 14)]
            slot_op = next((p for p in tail if "rip" in p.op_str), None)
            if slot_op is None or slot_op.mnemonic not in ("call", "jmp"):
                continue
            got = slot_op.address + slot_op.size + slot_op.disp
            if n == 86:
                if got != externals[9, "_rjem_sdallocx"]:
                    continue
            elif links.get(got) not in frames or links.get(got) in seeds:
                continue
            yield (q, got), dict(caller=caller, offset=op.address-caller, slot_offset=slot_op.address-caller,
                                 after=after, slot_op=slot_op.mnemonic)

    for n, lengths in sizes.items():
        for t, frame in sorted(frames.items()):
            if frame["end"]-t not in lengths:
                continue
            counts[n] += 1
            code = at(t, frame["end"]-t)
            matches = list(references(t, n, code))
            if matches:
                evidence.append(dict(start=t, length=len(code), credited=False, sha256=digest(code)))
                for key, site in matches:
                    pool[n][key].append(site)
    candidates = {n: [dict(helper=q, slot=g, slow_path=None if n == 86 else links[g], sites=sites)
                     for (q, g), sites in sorted(pool[n].items())] for n in sizes}

    def resolve(n, item, field):
        p, k, a, name = field
        require(a == -4, "PC-relative field")
        if p == (28 if n == 181 else 8):
            require(k == 4 and ("5close" if n == 181 else "Drop$GT$4drop") in name, "direct cleanup")
            return item["helper"], "disjoint helper candidate"
        if n in (80, 181) and p in ((33, 62) if n == 80 else (134, 163)):
            require(k == 9 and "9drop_slow" in name, "Arc::drop_slow")
            return item["slot"], "paired disjoint GOT slot"
        return externals[k, name], "external binding"

    trials = {}
    incoming = defaultdict(list)
    for v, seed in seeds.items():
        n, caller = seed["length"], seed["caller"]
        for p, op in decode(caller).items():
            if op.mnemonic in ("call", "jmp") and op.size == 5 and op.operands[0].imm == v:
                incoming[v].append(p)
        require(incoming[v], "disjoint caller "+hex(v))
        t = units[seed["unit"]]
        s = method(t, seed["section"])
        original = t.symbol_bytes(s)
        fields = relocations(t, s)
        trials[v] = []
        for item in candidates[n]:
            bindings = [resolve(n, item, f)[0] for f in fields]
            trials[v].append(link(v, original, fields, bindings))
    # Freeze every linked candidate before comparing any measured code.
    placements = {}
    for v, codes in trials.items():
        n = seeds[v]["length"]
        data = prior["read_va"](image, v, n)
        diffs = [sum(a != b for a, b in zip(code, data, strict=True)) for code in codes]
        require(diffs.count(0) == 1, "unique linked survivor "+hex(v))
        index = diffs.index(0)
        item = candidates[n][index]
        placements[v] = dict(index=index, caller=seeds[v]["caller"], incoming=incoming[v],
                             helper=item["helper"], slot=item["slot"], mismatches=diffs)
        decode(item["helper"])
        if n != 86:
            decode(item["slow_path"])

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    for v, seed in seeds.items():
        t = units[seed["unit"]]
        s = method(t, seed["section"])
        original = t.symbol_bytes(s)
        require(seed["source_symbol"] == s[0] and digest(original) == seed["source"]["body_sha256"] and
                len(original) == seed["length"] == frames[v]["end"]-v, "source and FDE extent")
        fields = relocations(t, s)
        slots = []
        for field in fields:
            q, kind = resolve(seed['length'], placements[v], field)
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
            {4: 19, 2: 8, 1: 7}, "source alias counts")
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
                               sites=[(v, p)]))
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
                                method="complete FDE, external caller, unique whole-body candidate",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 sizes=sizes, scanned=counts, candidates=candidates)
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
