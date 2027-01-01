"""Link serde_json map and sequence lookahead helpers in Linux x86-64 node #115."""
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
    (20, "b", "686293e8b0f462122ffcc2a4ea90d6411f7555b7bda1874997776ee1847afc75"),
]


def project(base, wave, name):
    return base / f"RE-005-node115-wave{wave}-serde-json-{name}-census" / "harness"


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
    by_size = defaultdict(list)
    for v, fr in frames.items():
        if all(fr["end"] <= t or v >= t+r["length"] for t, r in seeds.items()):
            by_size[fr["end"]-v].append(v)

    def at(v, size):
        require(all(v+size <= t or v >= t+r["length"] for t, r in seeds.items()),
                "measured interval in placement")
        return prior["read_va"](image, v, size)

    pattern = "hl_node115_sjb_bin-*.hl_node115_sjb_bin.*-cgu.00.rcgu.o"
    path, = directory.glob(pattern)
    units = {"reader": prior["NAME"]["Object"](path.read_bytes())}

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

    def rip(op):
        require("rip" in op.op_str and op.disp_offset+4 == op.size and
                struct.unpack("<i", op.bytes[-4:])[0] == op.disp, "RIP-relative instruction")
        return op.address+op.size+op.disp

    linked_proofs = {}

    def artifact(folder, file, sha):
        blob = (base / folder / file).read_bytes()
        require(digest(blob) == sha, "prior "+folder)
        linked_proofs[folder+'/'+file] = dict(file=file, sha256=sha)
        return blob

    reader = units["reader"]
    prior_rows = defaultdict(list)
    for suffix, wsha, bsha in (
            ("a", "0482c6670754d1b89682e7799ea31470248007445e75c71771612a73d467a740",
             "9936c861aff993bf39954d32aed1bc117733de3535cc8cf446b6915e3684424e"),
            ("b", "af56dd62f2003662a126b555f2cd4a7e2d96fdf715f3d3552f09c1de4f6d903f",
             "5d6ee26e1680d616f9b84373b1e68d5e0b8159f8ccd1a3651ae61b335d58b5d0")):
        prefix = f"RE-005-node115-wave20-serde-json-{suffix}-census"
        table = json.loads(artifact(prefix, "windows.json", wsha))
        inputs = artifact(prefix, "bodies.bin", bsha)
        for row in table["windows"]:
            v = row["start"]
            if v not in seeds:
                continue
            seed = seeds[v]
            idx = seed["section"]
            start = row["source"]["offset"]
            func = method(reader, idx)
            original = reader.symbol_bytes(func)
            require(row["end"] == v+len(original) and inputs[start:start+len(original)] == original and
                    digest(original) == row["source"]["body_sha256"], "prior "+prefix)
            fields = table
            for key in row["relocations"]["pointer"]:
                fields = fields[key]
            require(fields == [dict(offset=p, width=4, kind=k, addend=a) for p, k, a, n in
                               relocations(reader, func)], "prior relocation geometry")
            prior_rows[v].append(dict(id=row["id"], source_offset=start, fields=fields))
    prefix = "RE-002-node115-rmp-serde-json-monomorph-census"
    table = json.loads(artifact(prefix, "census.json",
                                "07022372d7230b3b163819fb3386bcd938472b14fb7915394865b8b848f5a987"))
    inputs = artifact(prefix, "bodies.bin", "b3a97a0f77a8103d15e5209fb5cf58b43e99dd4f6e7b1493bf7c5cdc12d3fd67")
    for row in table["windows"]:
        v = row["start"]
        if v not in seeds:
            continue
        start = row["source_body_offset"]
        func = method(reader, seeds[v]["section"])
        original = reader.symbol_bytes(func)
        require(row["end"] == v+len(original) and inputs[start:start+len(original)] == original and
                digest(original) == row["source_body_sha256"], "Wave 13 compiler body")
        fields = row["relocations"]
        require(fields == [dict(offset=p, width=4, type=k, addend=a) for p, k, a, n in
                           relocations(reader, func)], "Wave 13 geometry")
        prior_rows[v].append(dict(id=row["id"], source_offset=start, fields=fields))
    require(sum(map(len, prior_rows.values())) == 14 and all(prior_rows[v][0]["id"] == seed["id"]
            for v, seed in seeds.items()), "all source records and canonical IDs")

    def direct(v):
        return {p: i.operands[0].imm for p, i in decode(v).items() if i.bytes[0] == 0xe8 and
                i.mnemonic == "call" and i.size == 5}

    def read_location(q):
        if q not in links:
            return False
        length, line, col = struct.unpack("<QII", at(q+8, 16))
        return ((line, col) == (570, 9) and 0 < length <= 256 and
                at(links[q], length).endswith(b"/serde_json/src/read.rs"))

    def reader_pair(v):
        ops = decode(v)
        peeks = [(p, t) for p, t in direct(v).items() if t in by_size[102]]
        peek, = {t for p, t in peeks}
        external = decode(peek)
        require(external[38].mnemonic == "call" and direct(peek)[38] in by_size[184] and
                external[56].mnemonic == "jmp" and external[62].mnemonic == "lea" and
                external[69].mnemonic == "call", "peek_error layout")
        panic = rip(external[69])
        pairs = []
        for p, i in ops.items():
            if i.mnemonic != "lea" or "rip" not in i.op_str or i.size != 7:
                continue
            q = rip(i)
            if not read_location(q):
                continue
            nxt = ops[p+i.size]
            require(nxt.mnemonic == "call" and rip(nxt) == panic, "read.rs overflow pair")
            pairs.append((p, q))
        loc, = {q for p, q in pairs}
        return dict(caller=v, peek=peek, read=loc, panic=panic, peek_calls=peeks,
                    read_pairs=pairs, syntax=rip(external[56]), position=direct(peek)[38])

    placements = {}
    choices = defaultdict(set)
    for caller in (0x1596860, 0x1707920, 0x1e0fce0, 0x411ac80, 0x526d450):
        targets = {q for q in direct(caller).values() if q in seeds}
        require(sorted(seeds[q]["length"] for q in targets) == [303, 355], "map and sequence pair")
        group = reader_pair(caller)
        for q in sorted(targets):
            require(q not in placements, "disjoint assignment")
            placements[q] = dict(**group, incoming=[p for p, t in direct(caller).items() if t == q])

    # The two remaining helpers are each called by an adapter. In
    # both cases the same value method occurs under a 243-byte caller.
    def edge(v, off, size):
        q = direct(v)[off]
        require(frames[q]["end"]-q == size, "adapter length")
        return q

    traces = []
    for outer, key_at, key_size, inner_at, seq, seq_size in (
            (0x1fb0d00, 156, 290, 41, 0x1dd6880, 181),
            (0x21e0cf0, 162, 278, 35, 0x1de45a0, 184)):
        key = edge(outer, key_at, key_size)
        map_target = edge(key, inner_at, 355)
        seq_target = edge(seq, 21, 303)
        require(frames[seq]["end"]-seq == seq_size and map_target in seeds and seq_target in seeds,
                "paired incoming adapters")
        values = [q for q in direct(outer).values() if q in by_size[243]]
        val, = {q for q in values if direct(q).get(172) == direct(seq)[71]}
        group = reader_pair(val)
        require(direct(val)[101] == direct(val)[202] == group["peek"], "shared lookahead error")
        traces.append(dict(**group, outer=outer, key_adapter=key, seq_adapter=seq, value=direct(seq)[71],
                           map_target=map_target, sequence_target=seq_target))
    for role in ("peek", "read", "panic", "map_target", "sequence_target"):
        require(traces[0][role] == traces[1][role], "adapter agreement "+role)
    for role in ("map_target", "sequence_target"):
        q = traces[0][role]
        require(q not in placements, "additional incoming pair")
        placements[q] = dict(**traces[0], supporting_chains=traces)
    require(set(placements) == set(seeds) and len({r["peek"] for r in placements.values()}) == 6 and
            len({r["read"] for r in placements.values()}) == 5 and
            len({(r["panic"], r["position"], r["syntax"]) for r in placements.values()}) == 1,
            "coherent error destinations")

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC-relative field")
        role = {2: "read", 4: "peek", 9: "panic"}[k]
        if k == 2:
            require(struct.unpack_from("<II", obj.section(ref[2]), 16) == (597, 9),
                    "compiler read.rs location")
        else:
            require(("10peek_error" if k == 4 else "panic_const_add_overflow") in n,
                    "compiler helper identity")
        return placements[v][role], "external caller "+role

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
    require([len(aliases[v]) for v in sorted(seeds)] == [1]*12, "source alias counts")
    folder = "RE-002-i3929-vendor-peer-relocations"
    peers = json.loads(artifact(folder, "comparison.json",
                                "92a0a62f73a7d37223c2b43ebefc835de1ad0582d0196328566a76d518793fae"))
    placed = artifact(folder, "placed.bin", "470b20b3b86df477e9c827ad49f4d3bc38219b1088d1cfd0f15323008bd93386")
    rejected = artifact(folder, "rejected.bin", "5a0b07921c601c60252cd2a68c95bb51994882f9fbf45f83b6bc4275e7144ed1")
    partials = {}
    for old in peers["records"]:
        v = old["start"]
        if v not in methods:
            continue
        obj, func, raw, fields, slots, code = methods[v]
        trial = link(v, raw, fields, old["destinations"])
        start, off = old["source_offset"], old["rejected_offset"]
        partial = link(v, raw, fields[2:], slots[2:])
        require(old["id"] == seeds[v]["id"] and old["unlinked_sha256"] == digest(raw) and
                old["destinations"][2] == slots[2] and partial == placed[start:start+len(code)] and
                digest(partial) == old["source_body_sha256"], "peer overflow placement")
        require(rejected[off:off+len(code)] == trial and digest(trial) == old["trial_sha256"] and
                [i for i in range(len(code)) if trial[i] != code[i]] == old["trial_difference_offsets"] and
                [i for i in range(len(code)) if partial[i] != code[i]] == old["raw_difference_offsets"],
                "retained peer miss and differences")
        partials[v] = old
    require(len(partials) == 8, "original partials")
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
                                method="Wave 13 or Wave 20 FDE and direct incoming calls",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 prior_partials=partials, prior_rows=prior_rows)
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
