"""Rebuild node #115 serde_json storage and Value drop methods."""
import argparse
from collections import defaultdict
import json
import mmap
import os
from pathlib import Path
import runpy
import tempfile
import subprocess
import struct


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "RE-002-node115-clap-alloc-roles-link"
L = runpy.run_path(str(SOURCE / "rebuild.py"))
TARGET, RANGE, digest, require, symbol, relocations, apply = [L[k] for k in
    ("TARGET", "RANGE", "digest", "require", "symbol", "relocations", "apply")]


P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-randomstate-tls-link/rebuild.py"))
check_registry, geometry, link, relax = [P[k] for k in ("check_registry", "geometry", "link", "relax")]


def build(base, out):
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--manifest-path", HERE / "probe/Cargo.toml", "--target-dir", out],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    return out / "release/deps"


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    seeds = {r["start"]: r for r in json.loads((HERE / "windows.json").read_bytes())}
    links = prior["PREV"]["relative_relocations"](image)
    wrapper, small, large, bucket = sorted(seeds)

    def body(t):
        require(t not in seeds, "measured entry as witness")
        return prior["read_va"](image, t, frames[t]["end"]-t)

    def unit(key):
        path, = sorted(directory.glob("thinlto_w5_serde_http-*.serde_json-*-cgu."+key+".rcgu.o.rcgu.o"))
        return path, prior["NAME"]["Object"](path.read_bytes())

    path, o = unit("09")
    _, z = unit("07")
    units = {"09": o, "07": z}

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    m = method(o, 3)
    src = o.section(3)
    fs = relocations(o, m)
    tls, slow = fs[0][3], fs[-1][3]
    require(fs == [(3, 22, -4, tls), (43, 22, -4, tls), (51, 4, -4, slow)] and
            "11RandomState3new4KEYS" in tls and method(z, 7)[0] == slow, "storage specialization")
    std_path, = sorted(directory.glob("thinlto_w5_serde_http-*.std-*.rcgu.o"))
    std = prior["NAME"]["Object"](std_path.read_bytes())
    obj, = [s for s in std.syms if s[0] == tls and s[2]]
    require(obj[1] == 6 and obj[4] == 24 and std.secs[obj[2]]["name"].startswith(".tbss."),
            "RandomState definition")
    evidence = []
    sites = defaultdict(list)
    decoder = L["cs"].Cs(L["cs"].CS_ARCH_X86, L["cs"].CS_MODE_64)

    def witness(unit, index, blocks, delta=0):
        """Find a unique FDE by complete source intervals outside all four measurements."""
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
                    q = x if k == 22 else v+j-a+x
                    h = p-lo
                    if k == 22:
                        require(n == tls and a == -4, "same TLS role")
                        word = source[p-3:p+4]
                        if word == bytes.fromhex("4c8b3d00000000"):
                            predicted[h-3:h+4] = bytes.fromhex("49c7c7")+struct.pack("<i", q)
                        else:
                            predicted[h-3:h+4] = relax(word, k, a, q)
                    else:
                        require(k in (2, 4, 9) and source[p:p+4] == bytes(4), "compiler field")
                        struct.pack_into("<i", predicted, h, q+a-v-j)
                    entries.append(dict(source_offset=p, offset=j, name=n, kind=k, addend=a, address=q))
                if predicted != b[lo+shift:hi+shift]:
                    break
                traces.append(dict(lo=lo, hi=hi, shift=shift, sha256=digest(predicted), fields=entries))
            if len(traces) == len(parts):
                matches.append((v, traces))
        candidates = sorted(t for t, _ in matches)
        if f[0] == slow:
            require(len(matches) == 13, "same-shape storage alternatives")
            expected, = {q for t, p, q in sites[4, slow]}
            matches = [(t, traces) for t, traces in matches if t == expected]
        (addr, traces), = matches
        evidence.append(dict(candidates=candidates, symbol=f[0], start=addr, length=len(body(addr)), source_length=len(source),
                             source_sha256=digest(source), sha256=digest(body(addr)), blocks=traces,
                             credited=False))
        for trace in traces:
            for entry in trace["fields"]:
                sites[entry["kind"], entry["name"]].append((addr, entry["offset"], entry["address"]))
        return addr

    # No measured bytes, including the unregistered start candidates,
    # participate in this index.
    option = witness(o, 13, [(0, 157, 0), (272, 545, 0)])
    serializer = witness(o, 16, [(0, 303, 0)], delta=15)
    value = witness(z, 14, [(203, 248, 4), (254, 328, 4)])
    init = witness(z, 7, [(0, 83, 0)])

    def unique(kind, name):
        q, = {q for t, p, q in sites[kind, name]}
        return q

    for t, sym, count in ((small, method(o, 5), 1), (large, method(z, 11), 2),
                          (bucket, method(z, 17), 1), (value, method(z, 14), 3)):
        require(unique(4, sym[0]) == t and len(sites[4, sym[0]]) == count, "nested drop callers")
    require(unique(4, slow) == init, "serialize_map and storage body")
    displacement = unique(22, tls)
    require(len(sites[22, tls]) == 2, "two disjoint serializer instructions")

    def after(t):
        return (frames[t]["end"]+15) & ~15

    # The interrupted sequences preserve full unwind lengths. The
    # 25-byte method between storage and Vec stays unclaimed.
    require(after(wrapper) == small and after(small) == option and
            after(large) == value and after(value) == bucket and
            frames[after(init)]["end"]-after(init) == 25 and after(after(init)) == large,
            "aligned unit neighborhoods")
    # Independently check both TLS transformations with the original
    # serde_json object, including all three original relocations.
    checks = []
    for d in (displacement, displacement+8):
        emitted = P["native"](image, prior, path, m[0], tls, slow, d, init-wrapper)
        require(emitted == link(wrapper, src, fs, [d, d, init]), "rust-lld cross-check")
        checks.append(dict(displacement=d, sha256=digest(emitted)))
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
    alternatives[4].update([small, large, bucket])
    aliases = defaultdict(list)
    for file in sorted(directory.glob("thinlto_w5_serde_http-*.serde_json-*.rcgu.o.rcgu.o")):
        unit = prior["NAME"]["Object"](file.read_bytes())
        for candidate in unit.syms:
            if candidate[1] != 2 or not candidate[2]:
                continue
            for v, (owner, chosen, b, _, _, _) in methods.items():
                if candidate[4] == len(b) and unit.symbol_bytes(candidate) == b:
                    aliases[v].append(dict(unit=file.name.split("-cgu.")[-1].split(".")[0],
                                           section=candidate[2], symbol=candidate[0],
                                           fields=relocations(unit, candidate)))
    require(all(any(x["symbol"] == r["source_symbol"] for x in aliases[v])
                for v, r in seeds.items()), "selected compiler definitions")
    records, linked, sources = [], bytearray(), bytearray()
    controls_tls = []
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
            if n == slow:
                options.update(evidence[-1]["candidates"])
            alts = sorted(options-{slots[i]})
            failures = []
            for q in alts:
                changed[i] = q
                failures.append(wrong(link(v, raw, fields, changed)))
            if k == 22:
                original = raw[p-3:p+4]
                for label, word in (("unrelaxed", original), ("sign", relax(original, k, a, -slots[i])),
                                    ("previous", relax(original, k, a, slots[i]-8))):
                    controls_tls.append(dict(offset=p, method=label, source=original.hex(),
                                             mismatches=wrong(code[:p-3]+word+code[p+4:])))
            groups.append(dict(kind=k, name=n, address=slots[i],
                               sites=[(t, j) for t, j, _ in sites[k, n]]))
            refs.append(dict(method="disjoint compiler fields", index=len(groups)-1,
                             alternatives=alts, wrong_alias_mismatches=failures))
        row = seeds[v]
        require(row["source"]["offset"] == len(sources), "source interval")
        records.append(dict(id=row["id"], start=v, length=len(code), end=v+len(code), source_symbol=s[0],
                            dependency=row["dependency"], source_sha256=digest(raw), sha256=digest(code),
                            offset=len(linked), source_offset=len(sources), fields=fields, bindings=slots,
                            references=refs, before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                            wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                            section=s[2], source_candidates=len(aliases[v]), unwind=prior["profile"](image, frames[v], unit, s, links),
                            new=True, start_evidence=dict(method="aligned storage and Value drops" if v == wrapper
                                                         else "disjoint named drop calls")))
        linked.extend(code)
        sources.extend(raw)
    proof = dict(tls=dict(displacement=displacement, native=checks, controls=controls_tls,
                          geometry=geometry(image), definition=obj), references=[x["start"] for x in evidence],
                 compiler_candidates=aliases)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=digest((HERE / "probe/Cargo.lock").read_bytes()),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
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
