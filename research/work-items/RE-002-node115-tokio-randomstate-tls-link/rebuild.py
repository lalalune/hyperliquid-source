"""Rebuild node #115 Tokio FnOnce with independent RandomState TLS evidence."""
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
PROBE = "RE-002-node115-tokio-runtime-link"


def build(base, out):
    subprocess.run(["sh", base / PROBE / "compile.sh"], env=dict(os.environ, CARGO_TARGET_DIR=str(out)),
                   check=True)
    return out / "x86_64-unknown-linux-gnu/release/deps"


def native(image, prior, src, entry, tls, slow, value, distance):
    filesz, memsz, align = geometry(image)
    require(filesz < memsz+value < memsz-24 and value % 8 == 0, "TLS allocation")
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    linker = Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    # The complete clang-compatible Rust object is linked unchanged.
    # No relocation is synthesized. Supply only unresolved symbol
    # definitions and the observed TLS and text spacing.
    asm = f"""
.section .tdata,"awTR",@progbits
.balign {align}
.zero {filesz}
.section .tbss,"awT",@nobits
.zero {memsz+value-filesz}
.global {tls}
.type {tls},@tls_object
{tls}:
.zero {-value}
.text
.global {slow}
{slow}:
.global rust_eh_personality
rust_eh_personality:
.zero {-distance}
"""
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["as", "--64", "-o", "fixture.o"], cwd=tmp, input=asm, text=True, check=True)
        subprocess.run([linker, "-flavor", "gnu", "--gc-sections", "-pie", "-e", entry,
                        "fixture.o", src, "-o", "linked"], cwd=tmp, check=True)
        result = (Path(tmp) / "linked").read_bytes()
    require(geometry(result) == (filesz, memsz, align), "fixture PT_TLS geometry")
    segment, = [s for s in prior["PREV"]["sections"](result) if s["name"] == ".text"]
    require(segment["address"]-distance == struct.unpack_from("<Q", result, 24)[0], "entry offset")
    return result[segment["offset"]-distance:segment["offset"]-distance+60]


def generate(base, directory, image):
    require(digest(image) == TARGET, "node #115 target")
    prior = runpy.run_path(str(base / "RE-001-node115-l1map-pairs/rebuild.py"))
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    r, = json.loads((HERE / "windows.json").read_bytes())
    v = r["start"]

    def body(t):
        require(t != v, "measured wrapper as witness")
        return prior["read_va"](image, t, frames[t]["end"]-t)

    def unit(key):
        path, = sorted(directory.glob("parkprobe-*.tokio-*-cgu."+key+".*.o"))
        return path, prior["NAME"]["Object"](path.read_bytes())

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    path, o = unit("03")
    m = method(o, 8)
    src = o.symbol_bytes(m)
    fs = relocations(o, m)
    require(len(src) == r["length"] == frames[v]["end"]-v == 60 and
            digest(src) == r["source"]["body_sha256"] and m[0] == r["source_symbol"] and
            r["source"]["offset"] == 0 and r["section"] == 8, "wrapper compiler source")
    tls, slow = fs[0][3], fs[-1][3]
    require(fs == [(3, 22, -4, tls), (43, 22, -4, tls), (51, 4, -4, slow)] and
            "11RandomState3new4KEYS" in tls and "16get_or_init_slow" in slow, "typed fields")
    std_path, = sorted(directory.glob("parkprobe-*.std-*.rcgu.o"))
    std = prior["NAME"]["Object"](std_path.read_bytes())
    obj, = [s for s in std.syms if s[0] == tls and s[2]]
    require(obj[1] == 6 and obj[4] == 24 and std.secs[obj[2]]["name"].startswith(".tbss."),
            "RandomState TLS definition")
    def sequence(unit, indexes):
        matches = []
        for start, fr in frames.items():
            if start == v or fr["end"]-start != len(unit.section(indexes[0])):
                continue
            t = start
            rows = []
            for i in indexes:
                if t == v or t not in frames or frames[t]["end"]-t != len(unit.section(i)):
                    break
                b = body(t)
                f = method(unit, i)
                fields = relocations(unit, f)
                args = [t+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, n in fields]
                if apply(t, unit.section(i), fields, args) != b:
                    break
                rows.append(dict(start=t, section=i, symbol=f[0], fields=fields, targets=args,
                                 sha256=digest(b), source_sha256=digest(unit.section(i))))
                t = (frames[t]["end"]+15) & ~15
            if len(rows) == len(indexes):
                matches.append(rows)
        result, = matches
        return result

    # The FnOnce follows from working backwards from four other
    # compiler sections. Find their aligned run throughout .text.
    successors = sequence(o, (10, 13, 16, 21))
    require(v == successors[0]["start"]-64, "wrapper before Tokio drops")
    _, storage = unit("12")
    cluster = sequence(storage, (3, 14, 12, 16))
    where = cluster[1]["start"]
    callee = method(storage, 14)
    sides = dict(successors=successors, storage=cluster)
    require(callee[0] == slow, "compiler slow-path linkage")
    raw = storage.symbol_bytes(callee)
    helper_fields = relocations(storage, callee)
    (p, k, a, getrandom), = helper_fields
    require(k == 4 and "getrandom" in getrandom, "slow-path call")
    helpers = []
    for t, fr in sorted(frames.items()):
        if t == v or fr["end"]-t != len(raw):
            continue
        b = body(t)
        target = t+p-a+struct.unpack_from("<i", b, p)[0]
        if apply(t, raw, helper_fields, [target]) == b:
            helpers.append(dict(start=t, target=target, sha256=digest(b)))
    choices = {x["start"] for x in helpers}
    require(where in choices, "storage cluster entry")
    require(len(helpers) == 13 and len({h["target"] for h in helpers}) == 1,
            "common entropy source")

    # Recover the signed TLS allocation independently from two
    # complete disjoint FnOnce shapes in a separate text interval.
    references = []
    for t, fr in sorted(frames.items()):
        if not 0x1800000 <= t < 0x2000000 or fr["end"]-t != len(src):
            continue
        b = body(t)
        x, y = [struct.unpack_from("<i", b, p)[0] for p in (3, 43)]
        dest = t+55+struct.unpack_from("<i", b, 51)[0]
        if x == y and dest in choices and link(t, src, fs, [x, y, dest]) == b:
            references.append(dict(start=t, displacement=x, helper=dest, sha256=digest(b)))
    displacement, = {x["displacement"] for x in references}
    require(len(references) == 2 and all(x["helper"] != where for x in references), "TLS agreement")
    slots = [displacement, displacement, where]
    code = link(v, src, fs, slots)
    checks = []
    for value in (displacement, displacement+8):
        emitted = native(image, prior, path, m[0], tls, slow, value, where-v)
        require(emitted == link(v, src, fs, [value, value, where]) and
                (emitted == code) == (value == displacement), "unmodified rust-lld output")
        checks.append(dict(displacement=value, sha256=digest(emitted)))
    target = prior["read_va"](image, v, len(code))
    require(code == target and prior["read_va"](image, v+1, len(code)) != code, "raw comparison")
    def wrong(data):
        n = sum(a != b for a, b in zip(data, target))
        require(n and len(data) == len(target), "negative control")
        return n

    controls = []
    for j in range(len(slots)):
        alt = slots.copy()
        alt[j] += 8
        controls.append(wrong(link(v, src, fs, alt)))
    alternatives = sorted(choices-{where})
    failures = [wrong(link(v, src, fs, slots[:2]+[t])) for t in alternatives]
    rejected, variants = [], []
    for p, k, a, name in fs[:2]:
        before = src[p-3:p+4]
        for word, kind, add in ((before, 2, -4), (before, 9, -4), (before, 23, -4), (before, 22, 0),
                                (b"\x48\x8d"+before[2:], k, a), (before[:-1]+b"\x01", k, a)):
            try:
                relax(word, kind, add, displacement)
            except ValueError:
                rejected.append(dict(position=p, source=word.hex(), kind=kind, addend=add))
            else:
                raise ValueError("malformed TLS form")
        for label, word in (("unrelaxed", before), ("sign", relax(before, k, a, -displacement)),
                            ("previous", relax(before, k, a, displacement-8))):
            variants.append(dict(offset=p, control=label, word=word.hex(),
                                 mismatches=wrong(code[:p-3]+word+code[p+4:])))
    proof = dict(tls=dict(name=tls, definition=obj, displacement=displacement, geometry=geometry(image),
                          controls=variants, rejected=rejected, native=checks),
                 helpers=helpers, helper_source_sha256=digest(raw), helper_fields=helper_fields,
                 references=references, aliases=[m[0]], sides=sides)
    links = prior["PREV"]["relative_relocations"](image)
    references = [dict(method="disjoint TLS witnesses"), dict(method="disjoint TLS witnesses"),
                  dict(method="Tokio storage cluster", alternatives=alternatives,
                       wrong_alias_mismatches=failures)]
    record = dict(id=r["id"], start=v, length=len(code), end=v+len(code), source_symbol=m[0],
                  dependency=r["dependency"], source_sha256=digest(src), sha256=digest(code),
                  offset=0, source_offset=0, fields=fs, bindings=slots, references=references,
                  before_raw_equal_bytes=sum(a == b for a, b in zip(src, target)),
                  wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                  section=8, source_candidates=1, unwind=prior["profile"](image, frames[v], o, m, links),
                  new=True, start_evidence=dict(method="aligned FnOnce before compiler neighbors"))
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(src),
                  linked_sha256=digest(code), bytes=len(code), lock_sha256=digest((base / PROBE / "probe/Cargo.lock").read_bytes()),
                  raw_equal_before=record["before_raw_equal_bytes"], records=[record],
                  reference_groups=[], witnesses={}, aliases={}, placement_evidence=proof)
    return {"source-code.bin": src, "linked-code.bin": code,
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
