"""Link JSON sequence deserializers in Linux x86-64 node #115."""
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
    (20, "a", "aaebff4a36571d91375785c830b7bcd00037b7fa5657696b110949b7ed4f2ed6"),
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


def generate(base, directory, sja, image):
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
        "matrix": unit(directory, "thinlto_w3_matrix-*.thinlto_w3_matrix.*-cgu.06.rcgu.o"),
        "sja": unit(sja, "hl_node115_w20_sja_bin-*.hl_node115_w20_sja_bin.*-cgu.00.rcgu.o")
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

    choices = defaultdict(set)
    lookups = {}
    tables = {}
    placements = {}
    drops = {}

    def via(v, offset):
        op = decode(v)[offset]
        if op.mnemonic == "call" and op.bytes[0] == 0xe8:
            q = op.operands[0].imm
            decode(q)
        else:
            require(op.mnemonic == "lea" and "rip" in op.op_str, "data instruction")
            q = op.address + op.size + op.disp
        lookups[v, offset] = dict(body=v, offset=offset, bytes=op.bytes.hex(), value=q)
        return q

    # The two external 514-byte wrappers bracket these specializations.
    shared = {}
    for offset in (116, 237, 296, 348, 377, 398, 411, 424):
        left, right = [via(v, offset) for v in (0x525e070, 0x525eba0)]
        require(left == right, "shared sibling target")
        shared[offset] = left
    require(shared[411] == shared[424], "two depth counter references")
    for offset, suffix, line, column in ((398, b"/src/read.rs", 570, 9), (411, b"/src/de.rs", 1750, 17)):
        q = shared[offset]
        n, l, c = struct.unpack("<QII", at(q+8, 16))
        path = at(links[q], n)
        require(path.endswith(b"/serde_json"+suffix) and (l, c) == (line, column), "source location")
        lookups[q, 0] = dict(target=q, path_suffix=suffix.decode(), length=n, line=l, column=c)

    # Interpolate the ordered 32-byte table array only between checked
    # neighbours. Keep both endpoints in the audit for each interval.
    table_sites = [(0x525e070, 362), (0x525e6a0, 567), (0x525eba0, 362),
                   (0x525edb0, 870), (0x525f3f0, 280)]
    anchors = [(v, via(v, offset)) for v, offset in table_sites]
    fmt = links[anchors[0][1]+24]
    op = decode(fmt)[11]
    require(op.mnemonic == "lea" and at(op.address+op.size+op.disp, 10) == b"a sequence", "Expected fmt")
    for (a, l), (b, h) in zip(anchors, anchors[1:]):
        middle = sorted(v for v in frames if a < v < b)
        require(h-l == 32*(len(middle)+1) and all(v in seeds for v in middle), "table neighbours")
        for i, v in enumerate(middle, 1):
            q = l+32*i
            require(links[q+24] == fmt, "Expected fmt in table")
            tables[v] = dict(address=q, lower=l, upper=h, index=i, formatter=fmt,
                             bytes=at(q, 32).hex())
    require(set(tables) == set(seeds), "all tables")

    # Search disjoint medium-sized callers of the shared sequence
    # lookahead. Both cleanup paths must encode the same element size.
    lookahead = via(0x525e6a0, 246)
    allocator = externals[9, "_rjem_sdallocx"]
    candidates = defaultdict(list)
    visitor_sites = []

    def scale(ops):
        a, b, c = [(p.mnemonic, p.op_str) for p in ops]
        if c != ("xor", "edx, edx"):
            return None
        if b[0] == "shl" and b[1].startswith("rsi, "):
            return 1 << int(b[1][5:])
        if a[0] == "shl" and a[1].startswith("rax, ") and b[0] == "lea" and b[1].startswith("rsi, [rax + rax*"):
            return (1 << int(a[1][5:])) * (1 + int(b[1].split("*")[1][:-1]))
        return None

    for size in range(301, 550):
        for v in by_size[size]:
            body = at(v, size)
            if not any(v+i+5+struct.unpack_from("<i", body, i+1)[0] == lookahead
                       for i in range(size-4) if body[i] == 0xe8):
                continue
            ops = list(decode(v).values())
            incoming = [p.address-v for p in ops if p.bytes[0] == 0xe8 and p.operands[0].imm == lookahead]
            paths = [ops[i-3:i] for i, p in enumerate(ops) if i >= 3 and "rip" in p.op_str
                     and p.address+p.size+p.disp == allocator]
            if len(paths) != 2 or not incoming:
                continue
            widths = [scale(path) for path in paths]
            if widths[0] is None or widths[0] != widths[1]:
                continue
            candidates[widths[0]].append(v)
            choices[4].add(v)
            visitor_sites.append(dict(body=v, calls=incoming, width=widths[0],
                                      sites=[[(p.address-v, p.mnemonic, p.op_str) for p in path] for path in paths]))

    require({k: len(v) for k, v in candidates.items()} == {4: 1, 16: 2, 20: 1, 48: 1, 72: 1}, "visitor census")
    allocated = defaultdict(list)
    for v, row in seeds.items():
        obj = units[row["unit"]]
        indexes = {ref[2] for p, k, a, ref in obj.rels(row["section"]) if k == 4 and p in (480, 481, 496, 497)}
        idx, = indexes
        fn = method(obj, idx)
        original = obj.symbol_bytes(fn)
        fields = relocations(obj, fn)
        dest = [shared[296] if "serde_json..error..ErrorCode" in name else externals[k, name]
                for p, k, a, name in fields]
        hits = [q for q in by_size[len(original)] if link(q, original, fields, dest) == at(q, len(original))]
        q, = hits
        decode(q)
        # Shift by four, or shift and add a scaled copy (+8 or +2).
        steps = {bytes.fromhex("4989fe49c1e604"): 16,
                 bytes.fromhex("48c1e7034c8d34ff"): 72,
                 bytes.fromhex("48c1e7044c8d347f"): 48}
        width, = [w for op, w in steps.items() if op in original]
        allocated[width].append(v)
        drops[v] = dict(address=q, section=idx, symbol=fn[0], width=width, length=len(original),
                        fields=fields, bindings=dest, compiler_sha256=digest(original))
    for width, group in allocated.items():
        for v, q in zip(sorted(group), sorted(candidates[width]), strict=True):
            placements[v] = dict(width=width, visitor=q, candidates=sorted(candidates[width]),
                                 cleanup=drops[v]["address"], table=tables[v]["address"])

    def resolve(v, obj, field, ref):
        p, k, a, n = field
        require(a == -4, "PC-relative field")
        if (k, n) in externals:
            return externals[k, n], "external binding"
        if p == 194:
            require(k == 4 and "9visit_seq" in n, "visit_seq")
            return placements[v]["visitor"], "matching visitor stride and address order"
        if p in (480, 481, 496, 497):
            require(k == 4 and "drop_in_place" in n, "Result drop")
            return placements[v]["cleanup"], "full compiler cleanup"
        delta = seeds[v]["length"]-514
        if p in (117, 238, 297):
            require(k == 4, "early call")
            return shared[p-1], "sibling call"
        if p-delta in (349, 378):
            require(k == 4, "later call")
            return shared[p-delta-1], "sibling call"
        require(k == 2, "PC-relative data")
        original = obj.section(ref[2])
        if p-delta == 365:
            require(original.hex() == tables[v]["bytes"] and len(original) == 32, "Expected layout")
            (off, _, _, name), = obj.rels(ref[2])
            require(off == 24 and "Expected$GT$3fmt" in name[0], "Expected formatter")
            return placements[v]["table"], "bracketed vtable"
        require(p-delta in (401, 414, 427), "source location field")
        q = shared[p-delta-3]
        lookups[v, p] = dict(compiler_record=original.hex(), target_record=at(q, 24).hex())
        return q, "sibling Location address"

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
            {21: 2, 1: 2}, "source alias counts")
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
                                method="complete FDE, compiler section and external sequence sites",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, prior=linked_proofs, placements=placements,
                 cleanup=drops, visitors=visitor_sites, tables=tables, sibling_fields=list(lookups.values()))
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
    parser.add_argument("--sja", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    base = args.evidence_root.resolve()
    for wave, name, sha in PROJECTS:
        require(digest((project(base, wave, name) / "Cargo.lock").read_bytes()) == sha, "locked project")
    target = base.parents[1] / "artifacts/node/115/hl-node"
    with tempfile.TemporaryDirectory() as tmp, target.open("rb") as fh:
        require(bool(args.objects) == bool(args.sja), "supply both compiler directories together")
        directory = args.objects or build(base, (args.build_dir or Path(tmp)).resolve())
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(base, directory.resolve(), (args.sja or directory).resolve(), image)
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
