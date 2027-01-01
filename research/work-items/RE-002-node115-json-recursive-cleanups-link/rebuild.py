"""Link recursive element and slice cleanup helpers in Linux x86-64 node #115."""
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

    units = {"revm": unit(directory, "thinlto_w3_revm41-*.thinlto_w3_revm41.*-cgu.11.rcgu.o")}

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

    def node(v, size):
        require(v in by_size[size], "external FDE size "+hex(v))
        decode(v)
        return v

    def vector(v):
        node(v, 192)
        q = branch(v, 45)
        require(branch(v, 141) == q and q in seeds and seeds[q]["length"] == 273, "paired element calls")
        return q

    placements = {}
    choices = defaultdict(set)
    root = node(0x1553a90, 1648)
    v = branch(root, 1551)
    require(v == branch(root, 1599) == branch(node(branch(root, 1530), 40), 35, "jmp") and v in seeds,
            "element call and pair tail target")
    wrapper, = [q for q in by_size[315] if 0 < v-q <= 4096]
    element = node(branch(wrapper, 123), 537)
    pair = node(branch(wrapper, 268), 40)
    require(branch(pair, 35, "jmp") == element and branch(element, 428) == pair,
            "nearest preceding wrapper and reciprocal element method")
    placements[v] = dict(element=element, wrapper=wrapper, caller=root, pair=pair)

    # Two 308-byte wrappers each reach a 650-byte visitor and
    # a 194-byte adapter. The visitor reaches the same adapter.
    for wrapper in (0x1717e60, 0x3d81c40):
        node(wrapper, 308)
        adapter = node(branch(wrapper, 125), 194)
        visitor = node(branch(wrapper, 217), 650)
        require(branch(wrapper, 253) == adapter and
                all(branch(visitor, p) == adapter for p in (317, 525, 588)), "adapter edges")
        v = vector(branch(visitor, 96))
        q = branch(adapter, 92)
        rec = dict(element=v, wrapper=wrapper, caller=visitor, adapter=adapter)
        if q in seeds:
            require(seeds[q]["length"] == 411, "slice method")
            placements[q] = rec
        else:
            node(q, 411)
            require(branch(q, 53) == wrapper and all(branch(q, p) == v for p in (189, 316, 380)),
                    "sibling slice references")
        placements[v] = dict(**rec, sibling=q)

    wrapper = node(0x22f96e0, 147)
    adapter = node(branch(wrapper, 87, "jmp"), 284)
    require(adapter == branch(wrapper, 128), "adapter paths")
    v = vector(branch(adapter, 71))
    peer = node(branch(adapter, 236), 289)
    require(branch(peer, 125) == branch(peer, 237) == v and branch(peer, 164, "jmp") == branch(adapter, 141),
            "paired adapter and vector")
    placements[v] = dict(element=v, wrapper=wrapper, adapter=adapter, caller=peer)

    # Shared cleanup target in two disjoint 417-byte wrappers,
    # both reaching the same 212-byte method as the local wrappers.
    element = node(0x5b1ca90, 417)
    inner = node(branch(element, 216), 212)
    for q in (element, 0x525be70, 0x56329b0):
        node(q, 417)
        require(branch(q, 113) == branch(q, 365) == element and branch(q, 216) == inner,
                "common element family")
    for caller, size, first, second in ((0x4e2f950, 1861, 981, 1490), (0x595f490, 441, 241, 251)):
        node(caller, size)
        v = branch(caller, first)
        wrapper = node(branch(caller, second), 205)
        require(v in seeds and branch(wrapper, 77) == inner, "shared element helper")
        if size == 441:
            peer = node(0x595f650, 557)
            require(branch(peer, 357) == v and branch(peer, 367) == wrapper, "sibling method")
        else:
            require(branch(caller, 1409) == v, "second caller edge")
        placements[v] = dict(element=element, wrapper=wrapper, caller=caller, inner=inner)

    require(set(placements) == set(seeds), "all measured intervals")
    choices[4].update(seeds)

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC-relative field")
        if (k, n) in externals:
            return externals[k, n], "external binding"
        require(k == 4 and "drop_in_place" in n and "serde_json..value..Value" in n, "direct cleanup")
        role = "wrapper" if p in (54, 149) else "element"
        return placements[v][role], "independent peer "+role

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
    require(sorted(len(aliases[v]) for v in seeds) == [1]*7, "source alias counts")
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
