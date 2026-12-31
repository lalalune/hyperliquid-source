"""RE-011 issue 3917: rebuild three node 115 signature tracker functions and the library code they reach, twice.
Compares bytes and checks every relocation destination on both sides. Never runs either ELF."""
import argparse
import json
from pathlib import Path
import re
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
PROBE = "signature_pair_probe"
ROOTS = [0x368b9d0, 0x368e2e0, 0x368acd0]
# The target holds two copies of each of these functions (first address, second address, size, PC-relative fields).
# target() proves that the copies have the same bytes and destinations; the probe has one copy of each.
COPIES = [(0x36d3780, 0x36d5270, 362, [0x63, 0x97, 0x112, 0x137, 0x158, 0x160, 0x166]),
          (0x4553460, 0x45596d0, 311, [])]
FIRST_COPY = {b: a for a, b, _, _ in COPIES}
# fields.json: target address -> [end, claimed, probe symbol, fields]. The walk starts at the three roots and reaches
# every other function through a checked call. Functions with claimed=false are registered by other packets; they are
# compared here only because the walk passes through them.
# Field: [offset, type, target address, target meaning, probe meaning]. Type 4: direct call; 41: GOT slot; 2: Location.
FUNCTIONS = {int(k, 16): v for k, v in json.loads((HERE / "fields.json").read_text()).items()}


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
            out[va] = hex(val)
        elif info & 0xffffffff == 6:
            out[va] = syms[info >> 32]
    return out


def symbols(data, secs):
    """Function address -> symbol name without the hash, which depends on the build path."""
    names = table(data, secs, ".strtab")
    out = {}
    for name, info, _, _, value, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab")):
        if info & 0xf == 2 and size:
            text = names[name:names.index(0, name)].decode()
            out[value] = re.sub(r"17h[0-9a-f]{16}E.*$", "", text), size
    return out


def meaning(data, secs, dyn, syms, kind, d):
    if kind == 4:
        plt = [s for s in secs if s["name"] in (".plt", ".plt.sec") and s["address"] <= d < s["address"] + s["size"]]
        return "plt" if plt else syms[d][0] if syms else hex(d)
    if kind == 41:
        got = dyn[d]
        return syms[int(got, 16)][0] if syms and got.startswith("0x") else got
    size, line, column = struct.unpack("<QII", read(data, secs, d + 8, 16))
    path = read(data, secs, int(dyn[d], 16), size).decode()
    return "%s:%d:%d" % (path, line, column)


def destinations(body, va, fields):
    return [va + f[0] + 4 + struct.unpack_from("<i", body, f[0])[0] for f in fields]


def rows(va):
    return [dict(offset=o, width=4, type=t, addend=-4, target_va=d) for o, t, d, _, _ in FUNCTIONS[va][3]]


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    dyn = dynamic(data, secs)
    fdes = {r["start"]: r for r in eh_frame_records(data, secs)[1]}
    out = {}
    for va, (end, _, _, fields) in FUNCTIONS.items():
        require(fdes[va]["end"] == int(end, 16), "FDE changed: 0x%x" % va)
        body = read(data, secs, va, int(end, 16) - va)
        for d, f in zip(destinations(body, va, fields), fields):
            require(hex(d) == f[2], "0x%x field 0x%x target address" % (va, f[0]))
            require(meaning(data, secs, dyn, None, f[1], d) == f[3], "0x%x field 0x%x target meaning" % (va, f[0]))
        out[va] = body, fdes[va]
    for a, b, size, offsets in COPIES:
        pair = []
        for va in (a, b):
            require(fdes[va]["end"] == va + size, "FDE changed: 0x%x" % va)
            body = bytearray(read(data, secs, va, size))
            ends = destinations(body, va, [[o] for o in offsets])
            for o in offsets:
                body[o:o + 4] = bytes(4)
            pair.append((body, ends))
        require(pair[0] == pair[1], "copies differ: 0x%x" % a)
    return out


def build(path, captured):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release" / PROBE).read_bytes()
    secs = sections(data)
    dyn = dynamic(data, secs)
    syms = symbols(data, secs)
    forward, backward, out = {}, {}, {}

    def pair(a, b):
        """One target function corresponds to one probe function, and the reverse except for COPIES."""
        first = FIRST_COPY.get(a, a)
        require(forward.setdefault(a, b) == b and backward.setdefault(b, first) == first, "call mapping 0x%x" % a)

    for va in ROOTS:
        at, = [a for a, (n, _) in syms.items() if n == "a%x" % va]
        pair(va, at)
    todo = list(ROOTS)
    while todo:
        va = todo.pop()
        if va in out or va not in FUNCTIONS:
            continue
        at = forward[va]
        want, _ = captured[va]
        require(syms[at] == (FUNCTIONS[va][2], len(want)), "probe function for 0x%x" % va)
        body = read(data, secs, at, len(want))
        require(compare(body, want, rows(va))["relocation_qualified"], "bytes differ at 0x%x" % va)
        fields = FUNCTIONS[va][3]
        for d, f in zip(destinations(body, at, fields), fields):
            require(meaning(data, secs, dyn, syms, f[1], d) == f[4], "0x%x field 0x%x probe meaning" % (va, f[0]))
            if f[1] == 4 and f[4] != "plt":
                pair(int(f[2], 16), d)
                todo.append(int(f[2], 16))
        out[va] = body
    require(set(out) == set(FUNCTIONS), "unreached function")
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
    for va in sorted(v for v in FUNCTIONS if FUNCTIONS[v][1]):
        body, (want, fde) = bodies[va], captured[va]
        fields = rows(va)
        result = compare(body, want, fields)
        masked = {r["offset"] + i for r in fields for i in range(4)}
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
        functions[hex(va)] = dict(fde=fde, probe_symbol=FUNCTIONS[va][2], body_offset=len(blob), relocations=fields,
                                  target_body_sha256=digest(want), source_body_sha256=digest(body), comparison=result)
        blob += body
    toml = (HERE / "probe/Cargo.toml").read_text()
    report = dict(target_sha256=SHA, cargo=CARGO, builds=2, rejected_mutations=rejected, functions=functions,
                  path_only=sorted(hex(v) for v in FUNCTIONS if not FUNCTIONS[v][1]),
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
