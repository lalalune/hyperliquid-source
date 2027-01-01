"""Link Rust element and bucket vector cleanup helpers in Linux x86-64 node #115."""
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
    (2, "w2b", "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7"),
    (3, "w3_alloy25", "e1816dc1d858037ab3d1ec08ceac4c05aa40065b36db2c2932586414fc230e22"),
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
        "w2b": unit(directory, "thinlto_w2b-*.thinlto_w2b.*-cgu.05.rcgu.o"),
        "alloy": unit(directory, "thinlto_w3_alloy25-*.thinlto_w3_alloy25.*-cgu.00.rcgu.o")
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

    def branch(v, p, op="call"):
        i = decode(v)[p]
        require(i.mnemonic == op and i.size == 5 and i.bytes[0] in (0xe8, 0xe9), "direct cleanup edge")
        return i.operands[0].imm

    def rip(v, p, op):
        i = decode(v)[p]
        require(i.mnemonic == op and "rip" in i.op_str and i.disp_offset+4 == i.size,
                "RIP-relative instruction")
        return i.address+i.size+i.disp

    choices = defaultdict(set)
    families = []
    for caller in (0x154eac0, 0x15ae0a0, 0x5bcee00):
        require(caller in by_size[315], "caller FDE")
        element, member, pair = [branch(caller, p) for p in (123, 235, 268)]
        require(member in seeds and seeds[member]["length"] == 203 and pair in by_size[40] and
                branch(pair, 35, "jmp") == element and rip(pair, 21, "call") == externals[9, "_rjem_sdallocx"],
                "element and pair association")
        locs = [rip(caller, p, "lea") for p in (205, 214)]
        require(rip(caller, 221, "call") in [q for (k, n), q in externals.items()
                                       if k == 9 and "panic_const_add_overflow" in n], "overflow slot")
        choices[2].update(locs)
        choices[4].update((element, member, pair))
        families.append(dict(caller=caller, element=element, pair=pair, member=member, locations=locs))
    first, second, last = families
    require(all(first[k] == second[k] != last[k] for k in ("element", "pair", "locations")) and
            first["element"] in by_size[537] and last["element"] in by_size[169], "two cleanup families")
    main = first["element"]
    require(branch(main, 428) == first["pair"] and [rip(main, p, "lea") for p in (361, 373)] ==
            first["locations"], "reciprocal cleanup and shared panic addresses")
    decode(last["element"])
    for q, row in zip(first["locations"], [(2489, 9), (169, 43)], strict=True):
        n, line, column = struct.unpack("<QII", at(q+8, 16))
        require((line, column) == row and 0 < n < 256 and
                at(links[q], n).endswith(b"/hashbrown-0.15.2/src/raw/mod.rs"), "hashbrown Location")

    placements = {}
    vectors = [q for q, seed in seeds.items() if seed["length"] == 203]
    choices[4].update(vectors)
    for v, seed in seeds.items():
        group, = {a["element"] for a in families if abs(a["member"]-v) <= 1048576}
        rec = next(a for a in families if a["element"] == group)
        placements[v] = dict(element=group, pair=rec["pair"])
        if seed["length"] == 529:
            q, = [t for t in vectors if 0 < v-t <= 20480]
            require(group == main and branch(main, 428) == rec["pair"], "shared Value cleanup")
            placements[v].update(vector=q, locations=rec["locations"])
    require(len(vectors) == 8 and len({r["vector"] for r in placements.values() if "vector" in r}) == 6,
            "disjoint local vector pairs")

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC-relative field")
        if (k, n) in externals:
            return externals[k, n], "external binding"
        if k == 2:
            require(p in (364, 376), "location field")
            return placements[v]["locations"][(p-364)//12], "disjoint hashbrown location"
        require(k == 4 and "drop_in_place" in n, "cleanup call")
        role = {60: "element", 157: "pair", 114: "element", 268: "element", 395: "vector",
                429: "pair", 477: "element"}[p]
        return placements[v][role], "cleanup family "+role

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
    require(sorted(len(aliases[v]) for v in seeds) == [1]*6+[2]*8, "source alias counts")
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
                 families=families)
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
