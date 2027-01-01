"""Link serde_json Value cleanup helpers in Linux x86-64 node #115."""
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
    omitted = {v: r["length"] for v, r in seeds.items()}
    omitted.update({0x1d786d0: 2734, 0x525aa20: 2734})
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

    units = {
        "reader": unit(directory, "thinlto_w5_serde_http-*.thinlto_w5_serde_http.*-cgu.01.rcgu.o"),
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

    slot_dir = "RE-002-node115-thinlto-external-slots-link"
    catalog = json.loads(artifact(slot_dir, "bindings.json",
                                  "a06bacc4b8558da113cd5064008d689a829fc734f54fb8b80cf37119d49ebb2c"))
    bindings = {(k, n): q for k, n, q in catalog["bindings"]}

    def direct(v, off, length=None):
        i = decode(v)[off]
        require(i.mnemonic == "call" and i.size == 5 and i.bytes[0] == 0xe8, "direct edge")
        q = i.operands[0].imm
        require(q in frames and (length is None or frames[q]["end"]-q == length), "callee extent")
        return q

    # External readers containing both element cleanup and vector
    # cleanup paths. Check the repeated element destructor in each.
    anchors = {}
    calls = {}
    for v, length, primary, cleanup, element_size, wrappers, vec in (
            (0x157d160, 4967, 1901, 4876, 537, [2485], 4948),
            (0x1700f00, 2782, 1661, 2700, 273, [1963], 2763),
            (0x26fc990, 2782, 1677, 2700, 273, [1998, 2185], 2763)):
        require(v in by_size[length], "reader extent")
        ext = direct(v, primary, element_size)
        require(direct(v, cleanup) == ext, "two element calls")
        group = [ext]
        for p in wrappers:
            wrapper = direct(v, p)
            size = frames[wrapper]["end"]-wrapper
            require(size in (417, 529), "local destructor extent")
            second = 365 if size == 417 else 476
            require(direct(wrapper, 113) == direct(wrapper, second) == ext, "confirmed destructor pair")
            group.append(wrapper)
        vector = direct(v, vec, 192)
        require(vector in seeds and vector not in calls, "vector edge")
        calls[vector] = (v, ext)
        for q in group:
            require(q not in anchors, "disjoint families")
            anchors[q] = dict(element=ext, source=v, vector=vector, group=group)

    # Three other vector callers and a wrapper on the same error path.
    for v, p in ((0x153d940, 704), (0x1718540, 96), (0x22fd3d0, 71)):
        q = direct(v, p, 192)
        require(q in seeds and q not in calls, "vector caller")
        calls[q] = (v, None)
    more = direct(0x22fd3d0, 236, 289)
    require(direct(more, 125) == direct(more, 237) == direct(0x26fc990, 1677),
            "sibling element cleanup")
    # Derive the two disjoint Result families from external Value
    # and ErrorCode destructors. No call from either measured visitor
    # in the recursive-Value packet contributes to these assignments.
    visit = 0x26fc990
    first = direct(visit, 2185, 417)
    err1 = direct(direct(visit, 1473, 71), 52, 242)
    require(err1 == direct(direct(visit, 138, 102), 83), "shared error destructor")
    visit2 = 0x5264220
    second = direct(visit2, 1815, 417)
    err2 = direct(visit2, 2026, 242)
    require(err2 in seeds and direct(visit2, 2865) == direct(direct(visit2, 140, 102), 83) == err2,
            "second error destructor")
    require(second == direct(visit2, 2658) == direct(visit2, 3838) and
            direct(second, 113) == direct(second, 365), "second Value destructor")
    results = [(first, err1), (second, err2)]

    placements = {}
    choices = defaultdict(set)
    for v, seed in seeds.items():
        if seed["section"] == 663:
            anchor, = [q for q in anchors if abs(q-v) <= 32768]
            data = anchors[anchor]
            caller, element = calls.get(v, (None, None))
            require(element is None or element == data["element"], "caller agreement")
            placements[v] = dict(anchor=anchor, caller=caller, **data)
        elif seed["section"] == 539:
            (value, error), = [(q, e) for q, e in results if max(abs(v-q), abs(v-e)) <= 131072]
            placements[v] = dict(value=value, error=error)
        else:
            require(seed["section"] == 651 and v == err2, "error drop")
            placements[v] = dict(caller=visit2)

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC-relative addend")
        if (k, n) in bindings:
            return bindings[k, n], "external slot"
        require(k == 4 and "drop_in_place" in n, "drop call")
        if ref[2] == 651:
            return placements[v]["error"], "reader error path"
        if ref[2] == 640:
            return placements[v]["value"], "reader Value cleanup"
        require(ref[2] == 0 and "serde_json..value..Value" in n, "element role")
        return placements[v]["element"], "nearby element and wrapper"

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
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*10, "source alias counts")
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
                 anchors=anchors, result_pairs=results)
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
