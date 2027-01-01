"""Rebuild node #115 clap FnOnce with independent RandomState TLS evidence."""
import argparse
from collections import defaultdict
import json
import mmap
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


USAGE = runpy.run_path(str(HERE.parent / "RE-002-node115-clap-usage-link/rebuild.py"))
build, unique, adjacent, PREFIX = [USAGE[k] for k in ("build", "unique", "adjacent", "PREFIX")]


def check_registry(path, records):
    # Reject every overlap except reintegration of this same body.
    ranges = [(r["start"], r["end"]) for r in records]
    require(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), "packet overlap")
    rows = json.loads(path.read_bytes())["windows"]
    for t in rows:
        if t["target"] != "node115" or t["end"] <= ranges[0][0] or t["start"] >= ranges[-1][1]:
            continue
        for r in records:
            if t["end"] <= r["start"] or t["start"] >= r["end"]:
                continue
            require((r["id"], r["start"], r["end"], r["sha256"]) ==
                    (t["id"], t["start"], t["end"], t["target_body_sha256"]),
                    "registry collision " + t["id"])


def geometry(image):
    require(image[:6] == b"\x7fELF\x02\x01", "ELF64 LE")
    start = struct.unpack_from("<Q", image, 32)[0]
    stride, count = struct.unpack_from("<HH", image, 54)
    entries = [struct.unpack_from("<IIQQQQQQ", image, start+i*stride) for i in range(count)]
    (filesz, memsz, align), = [item[5:] for item in entries if item[0] == 7]
    require(filesz < memsz and not memsz % align, "aligned PT_TLS")
    return filesz, memsz, align


def link(v, raw, fields, slots):
    code = bytearray(raw)
    for (p, k, a, name), q in zip(fields, slots, strict=True):
        if k == 22:
            code[p-3:p+4] = relax(raw[p-3:p+4], k, a, q)
        else:
            require(k in (2, 4, 9) and raw[p:p+4] == bytes(4), "compiler relocation")
            struct.pack_into("<i", code, p, q+a-v-p)
    return bytes(code)


def relax(before, kind, addend, displacement):
    forms = {bytes.fromhex("488b0d"): bytes.fromhex("48c7c1"),
             bytes.fromhex("48033d"): bytes.fromhex("488dbf")}
    require(kind == 22 and addend == -4 and before[:3] in forms and before[3:] == bytes(4),
            "compiler TLS instruction")
    return forms[before[:3]]+struct.pack("<i", displacement)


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
.zero {distance-60}
.global {slow}
{slow}:
.global rust_eh_personality
rust_eh_personality:
"""
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["as", "--64", "-o", "fixture.o"], cwd=tmp, input=asm, text=True, check=True)
        subprocess.run([linker, "-flavor", "gnu", "--gc-sections", "-pie", "-e", entry,
                        src, "fixture.o", "-o", "linked"], cwd=tmp, check=True)
        result = (Path(tmp) / "linked").read_bytes()
    require(geometry(result) == (filesz, memsz, align), "fixture PT_TLS geometry")
    segment, = [s for s in prior["PREV"]["sections"](result) if s["name"] == ".text"]
    require(segment["address"] == struct.unpack_from("<Q", result, 24)[0], "entry offset")
    return result[segment["offset"]:segment["offset"]+60]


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
        path, = directory.glob("w5_cli*.clap-*.clap.*-cgu."+key+".*.o")
        return path, prior["NAME"]["Object"](path.read_bytes())

    def method(obj, i):
        s, = [s for s in obj.syms if s[1] == 2 and s[2] == i]
        return s

    path, o = unit("07")
    m = method(o, 83)
    src = o.symbol_bytes(m)
    fs = relocations(o, m)
    require(len(src) == r["length"] == frames[v]["end"]-v == 60 and
            digest(src) == r["source"]["body_sha256"] and m[0] == r["source_symbol"] and
            r["source"]["offset"] == 0 and r["section"] == 83, "wrapper compiler source")
    tls, slow = fs[0][3], fs[-1][3]
    require(fs == [(3, 22, -4, tls), (43, 22, -4, tls), (51, 4, -4, slow)] and
            "11RandomState3new4KEYS" in tls and "16get_or_init_slow" in slow, "typed fields")
    std_path, = directory.glob("w5_cli*.std-*.rcgu.o")
    std = prior["NAME"]["Object"](std_path.read_bytes())
    obj, = [s for s in std.syms if s[0] == tls and s[2]]
    require(obj[1] == 6 and obj[4] == 24 and std.secs[obj[2]]["name"].startswith(".tbss."),
            "RandomState TLS definition")
    _, other = unit("09")
    alias = method(other, 86)
    require(alias[0].split(".llvm.")[0] == m[0].split(".llvm.")[0] and
            other.symbol_bytes(alias) == src and relocations(other, alias) == fs, "wrapper alias")

    # Check the individual FDEs on both sides in the same compiler
    # unit. Only one such local pair brackets a 60-byte FDE.
    local = {t: fr for t, fr in frames.items() if RANGE[0] <= t < 0x1678000}
    pairs = []
    for t, fr in local.items():
        if fr["end"]-t != len(src):
            continue
        before = t-((len(o.section(81))+15) & ~15)
        after = (fr["end"]+15) & ~15
        if before not in local or after not in local or v in (before, after):
            continue
        sides = []
        for addr, i in ((before, 81), (after, 85)):
            b = body(addr)
            if len(b) != len(o.section(i)):
                break
            fields = relocations(o, method(o, i))
            args = [addr+p-a+struct.unpack_from("<i", b, p)[0] for p, k, a, n in fields]
            if apply(addr, o.section(i), fields, args) != b:
                break
            sides.append(dict(start=addr, section=i, fields=fields, targets=args, sha256=digest(b)))
        if len(sides) == 2:
            pairs.append((t, sides))
    (start, sides), = pairs
    require(start == v, "neighboring compiler sections")

    # Find the full get_or_init_slow shape independently. It has one
    # local occurrence and twelve outside this clap group.
    _, storage = unit("15")
    callee = method(storage, 4)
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
    where, = set(local) & choices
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
                 references=references, aliases=[m[0], alias[0]], sides=sides)
    links = prior["PREV"]["relative_relocations"](image)
    references = [dict(method="disjoint TLS witnesses"), dict(method="disjoint TLS witnesses"),
                  dict(method="unique local get_or_init_slow", alternatives=alternatives,
                       wrong_alias_mismatches=failures)]
    record = dict(id=r["id"], start=v, length=len(code), end=v+len(code), source_symbol=m[0],
                  dependency=r["dependency"], source_sha256=digest(src), sha256=digest(code),
                  offset=0, source_offset=0, fields=fs, bindings=slots, references=references,
                  before_raw_equal_bytes=sum(a == b for a, b in zip(src, target)),
                  wrong_per_reference=controls, wrong_binding_mismatches=sum(controls),
                  section=83, source_candidates=2, unwind=prior["profile"](image, frames[v], o, m, links),
                  new=True, start_evidence=dict(method="aligned FnOnce between compiler neighbors"))
    report = dict(target_sha256=TARGET, target="node115", source_sha256=digest(src),
                  linked_sha256=digest(code), bytes=len(code), lock_sha256=digest((SOURCE / "clap.lock").read_bytes()),
                  raw_equal_before=record["before_raw_equal_bytes"], records=[record],
                  reference_groups=[], witnesses={}, aliases={}, placement_evidence=proof)
    return {"source-code.bin": src, "linked-code.bin": code,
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
