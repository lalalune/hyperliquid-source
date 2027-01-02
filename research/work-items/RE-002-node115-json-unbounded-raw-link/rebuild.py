"""Link the serde_json RawValue construction and validation in Linux x86-64 node #115."""
import argparse
from collections import defaultdict
import json
import mmap
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
L = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-alloc-roles-link/rebuild.py"))
TARGET, digest, require, symbol, relocations = [L[k] for k in
    ("TARGET", "digest", "require", "symbol", "relocations")]
P = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-randomstate-tls-link/rebuild.py"))
check_registry, link = (P[k] for k in ("check_registry", "link"))
PROJECT = HERE.parent / "RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact"
LOCK = "730bd454d76ed4b2447f0951ec37d7aca44f74fdb5926d12f19017b68ef57b1a"


MANIFEST = "2531d51fcea8c98a1b281a583cff6aaf0bf52d502514e4657a1179179336b976"


def probe(out):
    manifest = (PROJECT / "Cargo.toml").read_bytes().replace(
        b'["raw_value"]', b'["raw_value", "unbounded_depth"]')
    require(digest(manifest) == MANIFEST, "serde_json features")
    path = out / "raw"
    path.mkdir(parents=True, exist_ok=True)
    (path / "Cargo.toml").write_bytes(manifest)
    shutil.copy2(PROJECT / "Cargo.lock", path / "Cargo.lock")
    shutil.copytree(PROJECT / "src", path / "src", dirs_exist_ok=True)
    return path / "Cargo.toml"


def build(base, out):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", "x86_64-unknown-linux-gnu", "--manifest-path", probe(out),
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

    def unit(name, key):
        path, = sorted(directory.glob("w7_serde_json_rmp_exact-*."+name+"-*-cgu."+key+".rcgu.o.rcgu.o"))
        return prior["NAME"]["Object"](path.read_bytes())

    units = {key: unit("serde_json", key) for key in ("00", "01", "03", "10")}

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    def sym(t, i):
        return method(t, i)[0]

    def single(k, name):
        q, = {q for _, _, q in sites[k, name]}
        return q

    def aligned(v):
        return (frames[v]["end"]+15) & ~15

    evidence = []
    sites = defaultdict(list)

    def witness(t, i, select=None):
        f = method(t, i)
        raw = t.symbol_bytes(f)
        fields = relocations(t, f)
        choices = {}
        for v in by_size[len(raw)]:
            actual = at(v, len(raw))
            addrs = [v+p-a+struct.unpack_from("<i", actual, p)[0] for p, k, a, name in fields]
            if link(v, raw, fields, addrs) == actual:
                choices[v] = addrs
        v = select(sorted(choices)) if select else next(iter(choices))
        require(v in choices and (select is not None or len(choices) == 1), "disjoint witness")
        slots = choices[v]
        evidence.append(dict(start=v, source_symbol=f[0], length=len(raw), candidates=sorted(choices),
                             source_sha256=digest(raw), fields=fields, bindings=slots, credited=False,
                             sha256=digest(at(v, len(raw)))))
        for (p, k, a, n), q in zip(fields, slots, strict=True):
            sites[k, n].append((v, p, q))
        return v

    validate, construct = sorted(seeds)
    serializer, parser, error, raw = units.values()
    previous = witness(serializer, 24)
    require("end_object" in sym(serializer, 24) and aligned(previous) == validate and
            aligned(validate) == next(v for v in sorted(frames) if v > validate),
            "first aligned FDE after end_object")
    # The exact parser body contains a call to peek_error. Its clean
    # reference supplies the destination for the validation method.
    parse = witness(parser, 30)
    require("deserialize_raw_value" in sym(parser, 30) and "peek_error" in sym(parser, 11),
            "raw parser and error helper")
    peek = single(4, sym(parser, 11))
    peek_sizes = (frames[peek]["end"]-peek, method(parser, 11)[4])
    require(peek_sizes == (102, 207), "open error helper extent gap")
    make = witness(error, 11)
    number = witness(parser, 9)
    require(aligned(number) == peek, "peek_error follows ParserNumber")
    invalid = witness(error, 36, lambda xs: links[single(9, sym(error, 36))])
    custom = witness(error, 40, lambda xs: single(4, sym(error, 40)))
    require(links[single(9, sym(error, 11))] == make, "make_error slot")
    require("from_trait" in sym(parser, 6) and "RawValue11from_string" in sym(raw, 3)
            and "memcpy" in [r[0] for _, _, _, r in error.rels(40)], "constructor and memcpy")

    def resolve(v, t, field, ref):
        p, k, a, n = field
        if k == 4 and n == sym(parser, 6):
            require(v == construct and ref[2] == 0, "cross-unit parser call")
            return validate, "adjacent validation FDE and compiler edge"
        if k == 4 and n == sym(parser, 30):
            require(v == validate and ref[2] == 30, "raw parser call")
            return parse, "unique parser witness"
        return single(k, n), "disjoint reference"

    groups, aliases = [], defaultdict(list)
    methods, kinds = {}, {}
    choices = defaultdict(set)
    choices[4].update(evidence[5]["candidates"])
    choices[9].update(p for p, q in links.items() if q in evidence[4]["candidates"])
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
                    aliases[v].append(dict(unit=name, section=candidate[2], symbol=candidate[0],
                                           same_fields=relocations(o, candidate) == fields))
    require([len(aliases[v]) for v in sorted(seeds)] == [1, 1], "source alias counts")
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
                require(str(err) == "compiler relocation", "nonzero source operand")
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
                            unwind=prior["profile"](image, frames[v], t, s, links),
                            new=row["new"], start_evidence=dict(
                                method="ordered compiler bodies and complete FDE" if row["new"] else "registered FDE",
                                fde_end=frames[v]["end"], alignment_remainder=v % 16)))
        linked.extend(code)
        sources.extend(original)
    proof = dict(compiler_candidates=aliases, manifest_sha256=MANIFEST, previous=previous,
                 parse=parse, peek=peek, peek_target_source_sizes=peek_sizes, make=make, number=number, invalid=invalid, custom=custom)
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(sources),
                  linked_sha256=digest(linked), bytes=len(linked), lock_sha256=LOCK,
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  reference_groups=groups, witnesses={x["start"]: x for x in evidence}, aliases={},
                  placement_evidence=proof)
    return {"source-code.bin": sources, "linked-code.bin": linked,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


def main():
    require(digest((PROJECT / "Cargo.lock").read_bytes()) == LOCK, "Wave 7 serde_json probe")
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
        probe(Path(tmp))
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
