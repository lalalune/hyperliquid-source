"""RE-010 #3914: rebuild the node #115 raw signature tracker add function twice, compare bytes
and check every relocation destination on both sides. Never runs either ELF."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]
SDALLOCX = (41, 0x64df4a0, 0x635de30, "je_sdallocx")
CLEANUP = (41, 0x64df4c0, 0x1680cab, "panic_in_cleanup")
UNWRAP = (41, 0x64df830, 0x1680c10, "13unwrap_failed")
MEMCMP = (41, 0x64dfb50, "memcmp", "memcmp")
RESUME = (4, 0x63f0a50, "plt", "plt")
MAP_UNWRAP = (2, 0x646f278, ("btree/map.rs", 306, 46), None)
# The probe is a different source file, so only the target's line and column are pinned.
ADD_LINE = (2, 0x6468b38, ("l1/src/raw_signature_tracker.rs", 231, 9), "src/main.rs")


def call(va, part):
    return 4, va, va, part


# name: (start, end, symbol parts, fields). Field: offset, (type, target address, target meaning, probe symbol)
# type 4: direct call; 41: GOT slot (function address or dynamic symbol); 2: PC-relative Location
FUNCTIONS = {
    "add": (0x368fa30, 0x369057e, ["signature_tracker_probe", "3add17h"], [
        (0x208, MEMCMP),
        (0x28e, call(0x4553fd0, "16binary_search_by")),
        (0x318, MEMCMP),
        (0x399, call(0x4551640, "16binary_search_by")),
        (0x56b, ADD_LINE),
        (0x570, call(0x4353610, "7sat_sum")),
        (0x5b3, call(0x3cd6e10, "5entry")),
        (0x5bd, call(0x3f15e80, "10or_default")),
        (0x619, call(0x3ccdac0, "5entry")),
        (0x623, call(0x3f16f70, "10or_default")),
        (0x63d, call(0x36874e0, "6quorum")),
        (0x67b, call(0x3ce3660, "6insert")),
        (0x696, call(0x36874e0, "6quorum")),
        (0x6d5, call(0x39261f0, "13clone_subtree")),
        (0x718, call(0x3ce3660, "6insert")),
        (0x734, call(0x4581fd0, "5clone")),
        (0x7d7, call(0x3927b60, "13clone_subtree")),
        (0x7ef, call(0x4587370, "5clone")),
        (0x973, call(0x36d23c0, "Votes$LT$")),
        (0xa71, call(0x3dbb3a0, "SpecFromIter")),
        (0xa92, SDALLOCX),
        (0xae2, MAP_UNWRAP),
        (0xae8, UNWRAP),
        (0xaf1, MAP_UNWRAP),
        (0xaf7, UNWRAP),
        (0xb17, call(0x36cdf70, "drop_in_place$LT$base..L1Map$LT$base..Address$C$base..Time")),
        (0xb1f, CLEANUP),
        (0xb3c, call(0x36d23c0, "Votes$LT$")),
        (0xb44, RESUME),
        (0xb4a, CLEANUP)]),
}
PROBE = "signature_tracker_probe"


def read(data, secs, va, n):
    hit = [s for s in secs if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
           and s["type"] != 8]
    require(len(hit) >= 1, "unmapped 0x%x" % va)
    s = hit[0]
    return data[va - s["address"] + s["offset"]:va - s["address"] + s["offset"] + n]


def table(data, secs, name):
    s, = [s for s in secs if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def dynamic(data, secs):
    names = table(data, secs, ".dynstr")
    syms = [names[n:names.index(0, n)].decode() for n, _, _, _, _, _ in
            struct.iter_unpack("<IBBHQQ", table(data, secs, ".dynsym"))]
    out = {}
    for va, info, val in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")):
        if info & 0xffffffff == 8:
            out[va] = val
        elif info & 0xffffffff == 6:
            out[va] = syms[info >> 32]
    return out


def symbols(data, secs):
    names = table(data, secs, ".strtab")
    out = {}
    for name, info, _, _, value, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab")):
        if info & 0xf == 2 and size:
            out.setdefault(value, []).append((names[name:names.index(0, name)].decode(), size))
    return out


def location(data, secs, dyn, va):
    size, line, column = struct.unpack("<QII", read(data, secs, va + 8, 16))
    return read(data, secs, dyn[va], size).decode(), line, column


def check(name, body, start, data, secs, dyn, syms=None):
    """Destinations of all fields: exact addresses in the target, symbols or constants in the probe."""
    plt = [s for s in secs if s["name"] in (".plt", ".plt.sec")]
    for off, (kind, want, meaning, part) in FUNCTIONS[name][3]:
        d = start + off + 4 + struct.unpack_from("<i", body, off)[0]
        what = "%s field +0x%x" % (name, off)
        if syms is None:
            require(d == want, what + " target address")
        if part == "plt":
            require(any(s["address"] <= d < s["address"] + s["size"] for s in plt), what + " PLT")
        elif kind == 4:
            require(syms is None or any(part in n for n, _ in syms[d]), what + " call")
        elif kind in (41, 42):
            got = dyn[d]
            if syms is None:
                require(got == meaning, what + " GOT")
            else:
                require(got == part if isinstance(got, str) else any(part in n for n, _ in syms[got]), what + " GOT")
        else:
            path, line, column = location(data, secs, dyn, d)
            if part and syms is not None:
                require(path == part, what + " Location")
            else:
                require(path.endswith(meaning[0]) and (line, column) == meaning[1:], what + " Location")


def rows(name):
    return [dict(offset=o, width=4, type=f[0], addend=-4, target_va=hex(f[1])) for o, f in FUNCTIONS[name][3]]


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    dyn = dynamic(data, secs)
    fdes = {r["start"]: r for r in eh_frame_records(data, secs)[1]}
    out = {}
    for name, (start, end, _, _) in FUNCTIONS.items():
        require(fdes[start]["end"] == end, "FDE changed: " + name)
        body = read(data, secs, start, end - start)
        check(name, body, start, data, secs, dyn)
        out[name] = body, fdes[start]
    return out


def build(path, captured):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release" / PROBE).read_bytes()
    secs = sections(data)
    dyn = dynamic(data, secs)
    syms = symbols(data, secs)
    out = {}
    for name, (start, end, parts, _) in FUNCTIONS.items():
        # Several monomorphic copies can share a name and size: take the first one equal outside the fields.
        for va in sorted(v for v, x in syms.items() for n, s in x if s == end - start and all(p in n for p in parts)):
            body = read(data, secs, va, end - start)
            if compare(body, captured[name][0], rows(name))["relocation_qualified"]:
                check(name, body, va, data, secs, dyn, syms)
                out[name] = body
                break
        require(name in out, "no equal probe function: " + name)
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    captured = target()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        bodies = build(Path(tmp) / "first", captured)
        require(bodies == build(Path(tmp) / "second", captured), "build drift")
    functions, blob, rejected = {}, b"", 0
    for name, body in bodies.items():
        want, fde = captured[name]
        fields = rows(name)
        result = compare(body, want, fields)
        masked = {o + i for o, _ in FUNCTIONS[name][3] for i in range(4)}
        for off in [o for o in range(0, len(want), 61) if o not in masked]:
            bad = bytearray(want)
            bad[off] ^= 1
            require(not compare(body, bad, fields)["relocation_qualified"], "missed mutation")
            rejected += 1
        for k, row in enumerate(fields):
            span = slice(row["offset"], row["offset"] + 4)
            if body[span] != want[span]:
                require(not compare(body, want, fields[:k] + fields[k + 1:])["relocation_qualified"], "missing mask")
                rejected += 1
        functions[name] = dict(fde=fde, body_offset=len(blob), relocations=fields, target_body_sha256=digest(want),
                               source_body_sha256=digest(body), comparison=result)
        blob += body
    toml = (HERE / "probe/Cargo.toml").read_text()
    report = dict(target_sha256=SHA, cargo=CARGO, builds=2, rejected_mutations=rejected, functions=functions,
                  profile=toml[toml.index("[profile.release]"):toml.index("[workspace]")].strip(),
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    for name, value in [("records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()), ("body.bin", blob)]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    total = [f["comparison"] for f in functions.values()]
    print(json.dumps([len(total)] + [sum(c[k] for c in total) for k in
                                     ("bytes", "equal_non_relocation_bytes", "non_relocation_bytes")], sort_keys=True))


if __name__ == "__main__":
    main()
