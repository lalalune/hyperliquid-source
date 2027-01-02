"""Link pair cleanup probes to independently enumerated helpers in Linux x86-64 node #115."""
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
PROMOTIONS = runpy.run_path(str(HERE.parent / "RE-002-node115-json-expected-literals-link/promotions.py"))
same_symbol, check_report = (PROMOTIONS[k] for k in ("same_symbol", "check_report"))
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

    units = {f"w5_{i}": thin("w5_serde_http", i) for i in (2, 7, 13)}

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

    slot = externals[9, "_rjem_sdallocx"]
    other = externals[9, "_rjem_malloc"]
    require(slot != other and links[slot] in frames and links[slot] not in seeds, "allocator GOT")
    decode(links[slot])
    choices[9].add(other)
    timing = "RE-002-node115-hashbrown-timing-growth-link"
    cleanup_report = json.loads(artifact(timing, "linked-comparison.json",
                                         "6b6f8fd1d4231fed2462ce7e645c4da787cea7afa815f816668117172447e337"))
    cleanup_code = artifact(timing, "linked-code.bin",
                            "681b09263b169d7af95de469e9b8d99100adb047df579b78f8df6a5b957fa04b")
    timing_pairs = {}
    for row in cleanup_report["records"]:
        if row["length"] != 144:
            continue
        q = int(row["id"].split("-")[-1], 16)
        p = row["offset"]
        code = cleanup_code[p:p+144]
        require(frames[q]["end"] == q+144 and at(q, 144) == code, "timing helper")
        timing_pairs[q] = dict(id=row["id"], offset=p, sha256=digest(code), credited=False)
    require(len(timing_pairs) == 9, "nine earlier helpers")

    relative = defaultdict(list)
    for p, q in links.items():
        if q in seeds:
            relative[q].append(p)
    primary = {}
    incoming = {}
    for v, seed in seeds.items():
        sites, refs = defaultdict(list), []
        for caller in seed["callers"]:
            for p, op in decode(caller).items():
                if op.mnemonic == "lea" and "rip" in op.op_str and op.address+op.size+op.disp == v:
                    refs.append((caller, p, op.mnemonic))
                if op.bytes[0] not in (0xe8, 0xe9) or op.size != 5:
                    continue
                q = op.operands[0].imm
                if q == v:
                    refs.append((caller, p, op.mnemonic))
                if q in frames and q not in seeds:
                    sites[q].append((caller, p))
            require(any(t == caller for t, i, op in refs), "caller "+hex(caller))
            del decoded[caller]
        require(refs or relative[v], "independent reference")
        primary[v] = dict(sites)
        incoming[v] = dict(direct=refs, relative=relative[v])

    # A second search covers cleanup styles with no second call from the
    # immediate caller. Record all hits in each bounded size family.
    secondary = defaultdict(list)
    lengths = (82, 99, 102, 129, 590, 1252)
    counts = Counter()
    for t, frame in sorted(frames.items()):
        n = frame["end"]-t
        if n not in lengths:
            continue
        counts[n] += 1
        code = at(t, n)
        ops = list(prior["MD"].disasm(code, t))
        slots = [op.address-t for op in ops if "rip" in op.op_str and op.address+op.size+op.disp == slot]
        if not slots:
            continue
        matched = False
        for i, op in enumerate(ops):
            if op.bytes[0] not in (0xe8, 0xe9) or op.size != 5:
                continue
            q = op.operands[0].imm
            if q not in frames or q in seeds:
                continue
            after = [u.mnemonic for u in ops[i+1:i+6]]
            terminal = i > 0 and not after and ops[i-1].mnemonic == "ret"
            if terminal or after in (["mov", "test", "je", "mov", "xor"],
                                     ["add", "dec", "jne", "mov", "test"],
                                     ["mov", "mov", "neg", "jno", "add"]):
                secondary[q].append(dict(caller=t, offset=op.address-t, slots=slots,
                                         after=after, terminal=terminal))
                matched = True
        if matched:
            evidence.append(dict(start=t, length=n, credited=False, sha256=digest(code)))

    # Link the union of helper candidates at every start before consulting
    # measured bodies. Keep each candidate's whole-body mismatch count.
    trials = {}
    for v, seed in seeds.items():
        t = units[seed["unit"]]
        s = method(t, seed["section"])
        fields = relocations(t, s)
        require(len(fields) == 2 and fields[0] == (23, 9, -4, "_rjem_sdallocx") and
                fields[1][:3] == (36, 4, -4) and "drop_in_place" in fields[1][3], "cleanup fields")
        original = t.symbol_bytes(s)
        pool = set(primary[v]) | set(secondary) | set(timing_pairs)
        trials[v] = {q: link(v, original, fields, [slot, q]) for q in sorted(pool)}
    placements = {}
    for v, codes in trials.items():
        data = prior["read_va"](image, v, 40)
        diffs = {q: sum(a != b for a, b in zip(code, data, strict=True)) for q, code in codes.items()}
        require(list(diffs.values()).count(0) == 1, "unique linked survivor "+hex(v))
        q, = [q for q, mismatch in diffs.items() if not mismatch]
        decode(q)
        placements[v] = dict(helper=q, incoming=incoming[v], peers=primary[v],
                             from_caller=q in primary[v], from_secondary=q in secondary,
                             from_timing=q in timing_pairs, mismatches=diffs)

    def resolve(v, field):
        if field[0] == 23:
            return slot, "external sized deallocation slot"
        return placements[v]["helper"], "whole-body helper candidate"

    methods, groups, kinds, aliases = {}, [], {}, defaultdict(list)
    for v, seed in seeds.items():
        t = units[seed["unit"]]
        s = method(t, seed["section"])
        original = t.symbol_bytes(s)
        require(same_symbol(seed["source_symbol"], s[0]) and digest(original) == seed["source"]["body_sha256"] and
                len(original) == seed["length"] == frames[v]["end"]-v, "source and FDE extent")
        fields = relocations(t, s)
        slots = []
        require(len(fields) == 2, "two fields")
        for field in fields:
            q, kind = resolve(v, field)
            p, k, a, n = field
            slots.append(q)
            choices[k].add(q)
            kinds[v, p] = kind
        methods[v] = t, s, original, fields, slots, link(v, original, fields, slots)
        key = s[0]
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
    require(Counter(len(aliases[s[0]]) for _, s, *_ in methods.values()) ==
            {3: 56}, "source alias counts")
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
                                method="complete FDE, compiler section and disjoint reference",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 scanned=counts, secondary=secondary, timing=timing_pairs)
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
        elif name == "linked-comparison.json":
            check_report((HERE / name).read_bytes(), data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()
