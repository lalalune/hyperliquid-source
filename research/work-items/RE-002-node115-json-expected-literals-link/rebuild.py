"""Link Serde expectation methods using literal evidence in Linux x86-64 node #115."""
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
PROMOTIONS = runpy.run_path(str(HERE / "promotions.py"))
same_symbol, check_report = (PROMOTIONS[k] for k in ("same_symbol", "check_report"))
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
    links = prior["PREV"]["relative_relocations"](image)
    omitted = {v: r["length"] for v, r in seeds.items()}
    def at(v, size):
        require(all(v+size <= t or v >= t+n for t, n in omitted.items()),
                "measured interval in placement")
        return prior["read_va"](image, v, size)

    def unit(root, pattern):
        path, = sorted(root.glob(pattern))
        return prior["NAME"]["Object"](path.read_bytes())

    units = {}
    for crate, suffix in [("hl_node115_rmp_json_lib", "01"), ("hl_node115_rmp_json_lib", "12"),
                          ("serde_core", "0"), ("serde_json", "09"), ("serde_json", "10")]:
        units[f"{crate}_{int(suffix)}"] = unit(
            directory, f"hl_node115_rmp_json_bin-*.{crate}-*-cgu.{suffix}.rcgu.o.rcgu.o")

    def method(obj, row):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == row["section"]
              and same_symbol(row["source_symbol"], s[0])]
        return s

    evidence = []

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

    # Restrict literal discovery to the file-backed .rodata section.
    rostart = 0x430400
    rodata = at(rostart, 0x76e640)

    def literal(obj, s):
        raw = obj.symbol_bytes(s)
        require(raw[18] == 0xba and len(raw) == 25, "mov edx, size")
        size, = struct.unpack_from("<I", raw, 19)
        (p, kind, addend, ref), = obj.rels(s[2])
        require((p, kind, addend) == (14, 2, -4) and ref[2] and (not ref[4] or ref[4] >= size), "literal reference")
        chunk = obj.section(ref[2])[ref[3]:ref[3]+size]
        require(0 < len(chunk) == size, "literal extent")
        return chunk

    incoming = defaultdict(list)
    for slot, q in links.items():
        if q in seeds:
            incoming[q].append(slot)
    require(set(incoming) == set(seeds), "relative reference for each method")

    def locations(data):
        offset = 0
        while (offset := rodata.find(data, offset)) >= 0:
            yield rostart+offset
            offset += 1

    probes = {}
    sources_by_symbol = {}
    scan = {}
    aliases = defaultdict(list)
    for name, obj in sorted(units.items()):
        for s in obj.syms:
            if s[1] != 2 or not s[2] or s[4] != 25:
                continue
            raw = obj.symbol_bytes(s)
            if raw[18] != 0xba or raw[:3] != bytes.fromhex("488b3e"):
                continue
            fields = relocations(obj, s)
            if len(fields) != 1 or fields[0][:3] != (14, 2, -4):
                continue
            if not obj.rels(s[2])[0][3][2]:
                continue
            data = literal(obj, s)
            aliases[raw, data].append(dict(unit=name, section=s[2], symbol=s[0], fields=fields))

    for seed in seeds.values():
        name = seed["source_symbol"]
        if name in probes:
            continue
        t = units[seed["unit"]]
        s = method(t, seed)
        raw, fields, data = t.symbol_bytes(s), relocations(t, s), literal(t, s)
        require(aliases[raw, data] and "serde_core..de.." in name, "Serde formatter source")
        sources_by_symbol[s[0]] = aliases[raw, data]
        probes[name] = raw, fields, data, s[0]
        locs = sorted(locations(data))
        require(locs, "literal presence")
        scan[s[0]] = dict(literal=data.decode(), locations=locs, sha256=digest(data))

    # Resolve and link every occurrence of the compiler literal before any
    # measured code is read. Matching bytes alone do not identify the type.
    trials = {}
    for v, seed in seeds.items():
        name = seed["source_symbol"]
        raw, fields, data, observed = probes[name]
        trials[v] = {q: link(v, raw, fields, [q]) for q in scan[observed]["locations"]}
    placements = {}
    for v, codes in trials.items():
        target = prior["read_va"](image, v, 25)
        diffs = {q: sum(a != b for a, b in zip(code, target, strict=True)) for q, code in codes.items()}
        require(list(diffs.values()).count(0) == 1, "unique linked survivor "+hex(v))
        q, = [q for q, mismatch in diffs.items() if not mismatch]
        placements[v] = dict(address=q, incoming=incoming[v], mismatches=diffs)
    for q in sorted({x["address"] for x in placements.values()}):
        length, = {len(probes[seeds[v]["source_symbol"]][2]) for v, x in placements.items() if x["address"] == q}
        evidence.append(dict(start=q, length=length, sha256=digest(at(q, length)), credited=False))

    # A second JSON probe has the same body but fails the unwind gate.
    bad = units["serde_json_10"]
    fn, = [s for s in bad.syms if s[1] == 2 and s[2] == 9]
    body, fields, data = bad.symbol_bytes(fn), relocations(bad, fn), literal(bad, fn)
    require(data == b"raw value", "negative probe literal")
    rejected = {}
    for v in (0x15a02b0, 0x1740000, 0x25ebc40, 0x50d8df0):
        trials = {q: link(v, body, fields, [q]) for q in locations(data)}
        raw = at(v, len(body))
        hits = [q for q, code in trials.items() if code == raw]
        report = prior["profile"](image, frames[v], bad, fn, links)
        source, target = (bytes.fromhex(report[k]) for k in ("source_fde", "target_fde"))
        require(len(hits) == 1 and len(source) == 24 and len(target) == 20 and
                source[12:20] == target[12:] and source[-4:] == bytes(4), "FDE padding mismatch")
        rejected[v] = dict(symbol=fn[0], credited=False, raw_sha256=digest(raw), address=hits[0],
                           unwind=report)

    choices = defaultdict(set)
    methods, groups, kinds = {}, [], {}
    for v, seed in seeds.items():
        t = units[seed["unit"]]
        s = method(t, seed)
        original = t.symbol_bytes(s)
        require(same_symbol(seed["source_symbol"], s[0]) and digest(original) == seed["source"]["body_sha256"] and
                len(original) == seed["length"] == frames[v]["end"]-v, "source and FDE extent")
        fields = relocations(t, s)
        slots = []
        require(len(fields) == 1, "literal field")
        for field in fields:
            q, kind = placements[v]["address"], "compiler literal occurrence"
            p, k, a, n = field
            slots.append(q)
            choices[k].add(q)
            kinds[v, p] = kind
        methods[v] = t, s, original, fields, slots, link(v, original, fields, slots)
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
                            source_corruptions=len(original), section=s[2], source_candidates=len(sources_by_symbol[s[0]]),
                            unwind=unwind(v, t, s),
                            new=row["new"], start_evidence=dict(
                                method="complete FDE, compiler section and disjoint reference",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=sources_by_symbol, scan=scan, placements=placements, rejected=rejected)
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
