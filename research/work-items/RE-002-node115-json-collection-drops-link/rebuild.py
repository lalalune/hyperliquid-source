"""Rebuild node #115 serde_json collection drops and IndexMap hashing."""
import argparse
from collections import defaultdict
import json
import mmap
from pathlib import Path
import runpy
import tempfile
import struct


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-002-node115-clap-alloc-roles-link"
L = runpy.run_path(str(SOURCE / "rebuild.py"))
TARGET, RANGE, digest, require, symbol, relocations, apply = [L[k] for k in
    ("TARGET", "RANGE", "digest", "require", "symbol", "relocations", "apply")]


P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-randomstate-tls-link/rebuild.py"))
check_registry, link = (P[k] for k in ("check_registry", "link"))
PROBE = HERE.parent / "RE-002-node115-json-randomstate-drop-link"
build = runpy.run_path(str(PROBE / "rebuild.py"))["build"]


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    links = prior["PREV"]["relative_relocations"](image)

    def body(t):
        require(t not in seeds, "measured entry as witness")
        return prior["read_va"](image, t, frames[t]["end"]-t)

    def unit(key):
        path, = directory.glob("thinlto_w5_serde_http-*.serde_json-*-cgu."+key+".rcgu.o.rcgu.o")
        return path, prior["NAME"]["Object"](path.read_bytes())

    units = {str(i).zfill(2): unit(str(i).zfill(2))[1] for i in range(12)}

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    evidence = []
    sites = defaultdict(list)
    decoder = L["cs"].Cs(L["cs"].CS_ARCH_X86, L["cs"].CS_MODE_64)

    def witness(unit, index, blocks, delta=0):
        """Find a unique FDE by complete source intervals outside all measurements."""
        f = method(unit, index)
        source = unit.symbol_bytes(f)
        boundaries = {x.address for x in decoder.disasm(source, 0)} | {len(source)}
        fields = relocations(unit, f)
        parts = []
        for lo, hi, shift in blocks:
            require(lo in boundaries and hi in boundaries, "compiler instruction boundaries")
            rels = [(p, k, a, n) for p, k, a, n in fields if lo <= p < hi]
            require(all(p+4 <= hi for p, k, a, n in rels), "no partial field")
            parts.append((lo, hi, shift, rels))
        matches = []
        for v, fr in frames.items():
            if v in seeds or fr["end"]-v != len(source)+delta:
                continue
            b = body(v)
            traces = []
            for lo, hi, shift, rels in parts:
                predicted = bytearray(source[lo:hi])
                entries = []
                for p, k, a, n in rels:
                    j = p+shift
                    x = struct.unpack_from("<i", b, j)[0]
                    q = v+j-a+x
                    h = p-lo
                    require(k in (2, 4, 9) and source[p:p+4] == bytes(4), "compiler field")
                    struct.pack_into("<i", predicted, h, q+a-v-j)
                    entries.append(dict(source_offset=p, offset=j, name=n, kind=k, addend=a, address=q))
                if predicted != b[lo+shift:hi+shift]:
                    break
                traces.append(dict(lo=lo, hi=hi, shift=shift, sha256=digest(predicted), fields=entries))
            if len(traces) == len(parts):
                matches.append((v, traces))
        candidates = sorted(t for t, _ in matches)
        if index == 3 and unit is units["08"]:
            require(len(candidates) == 5, "hashbrown alternative inventory")
            right = (frames[hash_start]["end"]+15) & ~15
            matches = [(v, b) for v, b in matches if v == right]
        if index == 13 and unit is units["06"]:
            require(len(candidates) == 16, "Hasher alias inventory")
            # Use disjoint JSON and hashbrown bounds. The 366-byte
            # KeyClassifier lies between write and the registered hash.
            matches = [(v, b) for v, b in matches if option < v < guard]
        (addr, traces), = matches
        evidence.append(dict(candidates=candidates, symbol=f[0], start=addr, length=len(body(addr)), source_length=len(source),
                             source_sha256=digest(source), sha256=digest(body(addr)), blocks=traces,
                             credited=False))
        for trace in traces:
            for entry in trace["fields"]:
                sites[entry["kind"], entry["name"]].append((addr, entry["offset"], entry["address"]))
        return addr

    # Exclude all seven measured FDEs. The Option intervals omit the
    # compiler-dependent middle of the 545-byte drop.
    option = witness(units["09"], 13, [(0, 157, 0), (272, 545, 0)])
    error_io = witness(units["02"], 14, [(0, 120, 0)])
    syntax = witness(units["02"], 17, [(0, 121, 0)])
    impl = witness(units["02"], 22, [(0, 239, 0)])
    # This same-unit Hasher has no relocations. Keep the whole raw
    # body as a disjoint definition, without taking its caller's fields.
    hash_start, = [v for v, row in seeds.items() if not row["new"]]
    guard = witness(units["08"], 3, [(0, 286, 0)])
    write = method(units["06"], 13)
    require(write[4] == 471 and not relocations(units["06"], write), "relocation-free Hasher")
    hasher = witness(units["06"], 13, [(0, 471, 0)])
    middle = (frames[hasher]["end"]+15) & ~15
    require(frames[middle]["end"]-middle == 366 and
            (frames[middle]["end"]+15) & ~15 == hash_start and
            (frames[hash_start]["end"]+15) & ~15 == guard, "Hasher neighborhood")
    sites[4, write[0]] = [(hasher, 0, hasher)]

    def unique(kind, name):
        q, = {q for t, p, q in sites[kind, name]}
        return q

    require(unique(4, method(units["02"], 22)[0]) == impl and
            ((error_io+120+15) & ~15) == syntax, "error constructors")
    value = method(units["07"], 14)
    bucket = method(units["07"], 17)
    for name, disps in ((value[0], [130, 284, 493]), (bucket[0], [445])):
        require([(v, p) for v, p, q in sites[4, name]] == [(option, p) for p in disps],
                "disjoint Option drop")
    methods = {}
    alternatives = defaultdict(set)
    for v, row in seeds.items():
        unit = units[row["unit"]]
        s = method(unit, row["section"])
        raw = unit.symbol_bytes(s)
        require(row["source_symbol"] == s[0] and digest(raw) == row["source"]["body_sha256"] and
                len(raw) == row["length"] == frames[v]["end"]-v, "source section and complete FDE")
        fields = relocations(unit, s)
        slots = [unique(k, n) for p, k, a, n in fields]
        for (_, k, _, _), q in zip(fields, slots):
            alternatives[k].add(q)
        methods[v] = unit, s, raw, fields, slots, link(v, raw, fields, slots)
    alternatives[4].update([impl, option, error_io, syntax])
    aliases = defaultdict(list)
    for key, obj in sorted(units.items()):
        for candidate in obj.syms:
            if candidate[1] != 2 or not candidate[2]:
                continue
            for v, (owner, chosen, b, fields, _, _) in methods.items():
                if candidate[4] == len(b) and obj.symbol_bytes(candidate) == b:
                    require(relocations(obj, candidate) == fields, "conflicting compiler fields")
                    aliases[v].append(dict(unit=key, section=candidate[2], symbol=candidate[0]))
    require([len(aliases[v]) for v in sorted(methods)] == [3, 3, 2, 2, 3, 1, 3],
            "source candidates")
    require(all(any(x["symbol"] == r["source_symbol"] for x in aliases[v])
                for v, r in seeds.items()), "selected compiler definitions")
    records, linked, sources = [], bytearray(), bytearray()
    groups = []
    for v, (unit, s, raw, fields, slots, code) in sorted(methods.items()):
        target = prior["read_va"](image, v, len(code))
        require(code == target and prior["read_va"](image, v+1, len(code)) != code, "raw body")
        def wrong(data):
            diff = sum(a != b for a, b in zip(data, target))
            require(diff and len(data) == len(target), "negative control")
            return diff

        refs, controls = [], []
        for i, (p, k, a, n) in enumerate(fields):
            changed = slots.copy()
            changed[i] += 8
            controls.append(wrong(link(v, raw, fields, changed)))
            options = alternatives[k].copy()
            if n == write[0]:
                options.update(evidence[-1]["candidates"])
            alts = sorted(options-{slots[i]})
            failures = []
            for q in alts:
                changed[i] = q
                failures.append(wrong(link(v, raw, fields, changed)))
            groups.append(dict(kind=k, name=n, address=slots[i],
                               sites=[(t, j) for t, j, _ in sites[k, n]]))
            refs.append(dict(method="disjoint definition" if n == write[0] else "disjoint compiler fields", index=len(groups)-1,
                             alternatives=alts, wrong_alias_mismatches=failures))
        row = seeds[v]
        require(row["source"]["offset"] == len(sources), "source interval")
        records.append(dict(id=row["id"], start=v, length=len(code), end=v+len(code), source_symbol=s[0],
                            dependency=row["dependency"], source_sha256=digest(raw), sha256=digest(code),
                            offset=len(linked), source_offset=len(sources), fields=fields, bindings=slots,
                            references=refs, before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            section=s[2], source_candidates=len(aliases[v]), unwind=prior["profile"](image, frames[v], unit, s, links),
                            new=row["new"], start_evidence=dict(
                                method="FDE and source extent" if row["new"] else "registered FDE",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(raw)
    proof = dict(references=[x["start"] for x in evidence], compiler_candidates=aliases)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=digest((PROBE / "probe/Cargo.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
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
