"""RE-010 #3914: rebuild five node #115 vote-set helpers of the raw signature tracker twice, compare
bytes and check every relocation destination on both sides. Never runs either ELF."""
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
MALLOC = (41, 0x64df480, 0x6355830, "je_malloc")
CLEANUP = (41, 0x64df4c0, 0x1680cab, "panic_in_cleanup")
ALLOC_ERROR = (41, 0x64df490, 0x141e251, "handle_alloc_error")
RAW_VEC_ERROR = (41, 0x64df498, 0x141e264, "7raw_vec12handle_error")
UNWRAP = (41, 0x64df830, 0x1680c10, "13unwrap_failed")
RESUME = (4, 0x63f0a50, "plt", "plt")
TREE_DROP = "BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop"


def call(va, part):
    return 4, va, va, part


# name: (start, end, symbol parts, fields). Field: offset, (type, target address, target meaning, probe symbol)
# type 4: direct call; 41/42: GOT slot (function address or dynamic symbol); 2: PC-relative Location
FUNCTIONS = {
    "quorum": (0x36874e0, 0x3687704, ["Votes$LT$", "6quorum"], [
        (0x0d2, call(0x451db50, "9from_iter")),
        (0x0dd, call(0x3bcad50, "7reached")),
        (0x0e9, call(0x392ea10, TREE_DROP)),
        (0x1d5, call(0x37cd3f0, "Iterator$GT$4next")),
        (0x1f6, call(0x3935fe0, TREE_DROP)),
        (0x212, call(0x392ea10, TREE_DROP)),
        (0x21a, RESUME),
        (0x220, CLEANUP)]),
    "votes_drop": (0x36d23c0, 0x36d252a, ["drop_in_place", "Votes$LT$base..Address$C", "Never"], [
        (0x063, SDALLOCX),
        (0x097, call(0x3905a40, "10dying_next")),
        (0x112, SDALLOCX),
        (0x137, call(0x390feb0, "10dying_next")),
        (0x158, call(0x36cdd20, "L1Map$LT$")),
        (0x160, RESUME),
        (0x166, CLEANUP)]),
    "tree_clone": (0x3927b60, 0x3927d08, ["BTreeMap", "13clone_subtree"], [
        (0x030, call(0x3927b60, "13clone_subtree")),
        (0x04e, MALLOC),
        (0x0c8, MALLOC),
        (0x108, (2, 0x646f260, ("btree/map.rs", 269, 63), None)),
        (0x10e, UNWRAP),
        (0x120, ALLOC_ERROR),
        (0x129, (2, 0x64650c8, ("btree/node.rs", 240, 77), None)),
        (0x12f, UNWRAP),
        (0x141, ALLOC_ERROR),
        (0x15e, call(0x34affe0, "7into_kv")),
        (0x175, call(0x34affe0, "7into_kv")),
        (0x185, SDALLOCX),
        (0x196, call(0x38ec650, "drop_in_place$LT$alloc..collections..btree..map..BTreeMap")),
        (0x19e, RESUME),
        (0x1a4, CLEANUP)]),
    "ring_clone": (0x4587370, 0x45875b1, ["VecDeque", "5clone"], [
        (0x034, RAW_VEC_ERROR),
        (0x048, MALLOC),
        (0x0fd, call(0x43bd910, "do_reserve_and_handle")),
        (0x16e, (42, 0x64df568, "memmove", "memmove")),
        (0x1a6, (42, 0x64df508, "memcpy", "memcpy")),
        (0x213, RAW_VEC_ERROR),
        (0x235, SDALLOCX),
        (0x23d, RESUME)]),
    "address_set": (0x451db50, 0x451dcf9, ["BTreeSet", "9from_iter"], [
        (0x04b, call(0x3dd4ec0, "SpecFromIter")),
        (0x078, MALLOC),
        (0x0dd, call(0x3595c90, "9bulk_push")),
        (0x11e, SDALLOCX),
        (0x14b, call(0x436ebb0, "25insertion_sort_shift_left")),
        (0x160, ALLOC_ERROR),
        (0x173, (41, 0x64e9420, 0x36fe7d0, "14driftsort_main")),
        (0x19d, SDALLOCX),
        (0x1a5, RESUME)]),
}
PROBE = "signature_votes_probe"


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
