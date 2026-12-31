"""RE-010 #3914: rebuild the node #115 nonce admission check 0x4228080 and its two unregistered callees
(VecDeque<u64>::binary_search_by 0x4551530, pending-eviction try_fold 0x450c430) twice and compare bytes.
Never runs either ELF."""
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
CHECK, SEARCH, FOLD = 0x4228080, 0x4551530, 0x450c430
TREE, SEARCH24 = 0x35bd8a0, 0x4555f40
FUNCS = [
    dict(name="check", start=CHECK, end=0x4228309, calls=[(0x193, SEARCH), (0x246, FOLD)]),
    dict(name="search", start=SEARCH, end=0x4551640, calls=[]),
    dict(name="fold", start=FOLD, end=0x450c75c,
         calls=[(0x7a, TREE), (0xde, SEARCH24), (0x1bb, TREE), (0x223, SEARCH24)]),
]
NAMES = dict([(SEARCH, "16binary_search_by"), (FOLD, "Iterator$GT$8try_fold"), (TREE, "11search_tree"),
              (SEARCH24, "16binary_search_by")])
# SEARCH and SEARCH24 share a symbol name once the hash is stripped, so the name alone cannot tell the u64 ring
# search (272 B) from the search over 24-byte entries (284 B). build() also requires each probe callee to have the
# target callee's FDE size, and the two leaf callees not compared as windows here to equal the target bytes.
LEAVES = (TREE, SEARCH24)


def section(data, secs, name):
    s, = [s for s in secs if s["name"] == name]
    return s, data[s["offset"]:s["offset"] + s["size"]]


def text_bytes(data, secs, va, length):
    s, raw = section(data, secs, ".text")
    off = va - s["address"]
    require(0 <= off <= s["size"] - length, "outside .text")
    return raw[off:off + length]


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fdes = eh_frame_records(data, secs)[1]
    out = []
    for f in FUNCS:
        fde, = [r for r in fdes if r["start"] == f["start"]]
        require(fde["end"] == f["end"], "FDE changed")
        body = text_bytes(data, secs, f["start"], f["end"] - f["start"])
        for off, dest in f["calls"]:
            require(body[off] == 0xe8 and f["start"] + off + 5 + struct.unpack_from("<i", body, off + 1)[0] == dest,
                    "target call")
        out.append((body, fde))
    callees = dict((f["start"], body) for f, (body, _) in zip(FUNCS, out))
    for va in LEAVES:
        fde, = [r for r in fdes if r["start"] == va]
        callees[va] = text_bytes(data, secs, va, fde["end"] - fde["start"])
    return out, callees


def stable(name):
    """Cargo hashes the clone path of the chrono path dependency into -C metadata, so legacy
    17h<16 hex>E symbol hashes differ between clones. Record names without them."""
    return re.sub(r"17h[0-9a-f]{16}E$", "E", name)


def cleared(body, rows):
    """The probe body with its recorded call fields zeroed, as in a relocatable object before linking. The
    linked values follow the probe's link layout, and that depends on the clone path: the path-dependent
    symbol hashes decide the order of the probe's two VecDeque::binary_search_by monomorphs (272 B and 284 B).
    compare() masks these fields, so the recorded body and comparison are the same from every path."""
    out = bytearray(body)
    for r in rows:
        out[r["offset"]:r["offset"] + r["width"]] = bytes(r["width"])
    return bytes(out)


def symbols(data, secs):
    _, tab = section(data, secs, ".symtab")
    _, names = section(data, secs, ".strtab")
    out = dict()
    for name, info, other, shndx, value, size in struct.iter_unpack("<IBBHQQ", tab):
        if info & 0xf == 2 and size:
            out[value] = (names[name:names.index(0, name)].decode(), size)
    return out


def build(path, callees):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release/nonce_probe").read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    check, = [va for va, (n, _) in syms.items() if "nonce_probe11nonce_check" in n]
    mine = dict([(CHECK, check)])
    bodies, rows = [], []
    for f in FUNCS:
        va = mine[f["start"]]
        name, size = syms[va]
        require(size == f["end"] - f["start"], "size of " + f["name"])
        body = text_bytes(data, secs, va, size)
        frows = []
        for off, dest in f["calls"]:
            require(body[off] == 0xe8, "call opcode")
            callee = va + off + 5 + struct.unpack_from("<i", body, off + 1)[0]
            require(NAMES[dest] in syms[callee][0], "callee kind")
            require(syms[callee][1] == len(callees[dest]), "callee size")
            if dest in LEAVES:
                require(text_bytes(data, secs, callee, syms[callee][1]) == callees[dest], "callee bytes")
            mine.setdefault(dest, callee)
            require(mine[dest] == callee, "callee identity")
            frows.append(dict(offset=off + 1, width=4, type=4, addend=-4, symbol=stable(syms[callee][0]),
                              target_va=hex(dest), callee_size=syms[callee][1]))
        bodies.append(body)
        rows.append(frows)
    require(len(set(mine.values())) == len(mine) and mine[SEARCH] != mine[SEARCH24], "distinct callees")
    return bodies, rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    captured, callees = target()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        bodies, rows = build(Path(tmp) / "first", callees)
        second, rows2 = build(Path(tmp) / "second", callees)
        require(bodies == second and [[r["offset"] for r in x] for x in rows] ==
                [[r["offset"] for r in x] for x in rows2], "build drift")
    layout = dict((f["name"], [struct.unpack_from("<i", body, r["offset"])[0] for r in frows])
                  for f, body, frows in zip(FUNCS, bodies, rows) if frows)
    bodies = [cleared(body, frows) for body, frows in zip(bodies, rows)]
    windows, blob, results = [], b"", []
    for f, body, frows, (tbody, fde) in zip(FUNCS, bodies, rows, captured):
        result = compare(body, tbody, frows)
        require(result["relocation_qualified"], "non-relocation difference in " + f["name"])
        rejected = 0
        for off in sorted(set([0, len(tbody) // 3, len(tbody) // 2, len(tbody) - 1])):
            if any(r["offset"] <= off < r["offset"] + 4 for r in frows):
                continue
            bad = bytearray(tbody)
            bad[off] ^= 1
            require(not compare(body, bad, frows)["relocation_qualified"], "missed mutation")
            rejected += 1
        for k in range(len(frows)):
            require(not compare(body, tbody, frows[:k] + frows[k + 1:])["relocation_qualified"], "missing mask")
            rejected += 1
        windows.append(dict(name=f["name"], start=hex(f["start"]), end=hex(f["end"]), fde=fde,
                            body_offset=len(blob), relocations=frows, target_body_sha256=digest(tbody),
                            source_body_sha256=digest(body), comparison=result, rejected_mutations=rejected))
        blob += body
        results.append((f["name"], result["bytes"], result["equal_non_relocation_bytes"], result["raw_equal"]))
    toml = (HERE / "probe/Cargo.toml").read_text()
    report = dict(target_sha256=SHA, cargo=CARGO, profile=toml[toml.index("[profile.release]"):].strip(),
                  builds=2, rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  windows=windows)
    for name, value in [("records.json", (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()), ("body.bin", blob)]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    print(json.dumps(dict(link_layout=layout), sort_keys=True))
    print(json.dumps(results, sort_keys=True))


if __name__ == "__main__":
    main()
