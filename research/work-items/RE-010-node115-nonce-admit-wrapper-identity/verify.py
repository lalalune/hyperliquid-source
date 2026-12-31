"""RE-010 #3914: rebuild the node #115 nonce admission wrapper 0x4228310 twice and compare bytes.
Never runs either ELF."""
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
START, END = 0x4228310, 0x4228578
GOT = [(0x2a, 0x64e5ae8, "in_set_a"), (0x3e, 0x64e6a80, "in_set_b")]
DATA = [(0x54, 0x456880, 4, "A1", 16), (0x5c, 0x450a10, 16, "A1", 0), (0x7d, 0x4524e0, 4, "A2", 16),
        (0x85, 0x456c20, 16, "A2", 0), (0xa6, 0x4513e0, 4, "A3", 16), (0xae, 0x451950, 16, "A3", 0)]
CALLS = [(0xfb, 0x4228080, "nonce_check"), (0x122, 0x454b8c0, "10insert_mut")]
CONSTS = dict(
    A1=bytes([0x67, 0x7d, 0x83, 0x1a, 0xef, 0x53, 0x28, 0x19, 0x08, 0x52, 0xe2, 0x4f, 0x13, 0xc4, 0x6c, 0xac, 0x05, 0xf9, 0x84, 0xe7]),
    A2=bytes([0x3c, 0x83, 0xa5, 0xca, 0xe3, 0x2a, 0x05, 0xe8, 0x8c, 0xa6, 0xa0, 0x35, 0x0e, 0xdb, 0x54, 0x01, 0x94, 0x85, 0x1a, 0x76]),
    A3=bytes([0x4d, 0xbf, 0x39, 0x4d, 0xa4, 0xb3, 0x48, 0xb8, 0x8e, 0x80, 0x90, 0xd2, 0x20, 0x51, 0xaf, 0x83, 0xe4, 0xcb, 0xae, 0xf4]))


def read(data, secs, va, n):
    hit = [s for s in secs if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
           and s["type"] != 8]
    require(len(hit) >= 1, "unmapped 0x%x" % va)
    s = hit[0]
    return data[va - s["address"] + s["offset"]:va - s["address"] + s["offset"] + n]


def relative(data, secs):
    s, = [s for s in secs if s["name"] == ".rela.dyn"]
    raw = data[s["offset"]:s["offset"] + s["size"]]
    return dict((va, val) for va, kind, val in struct.iter_unpack("<QQq", raw) if kind == 8)


def dest(body, start, off):
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


def symbols(data, secs):
    s, = [s for s in secs if s["name"] == ".symtab"]
    n, = [x for x in secs if x["name"] == ".strtab"]
    tab, names = data[s["offset"]:s["offset"] + s["size"]], data[n["offset"]:n["offset"] + n["size"]]
    out = dict()
    for name, info, other, shndx, value, size in struct.iter_unpack("<IBBHQQ", tab):
        if info & 0xf == 2 and size:
            out[value] = (names[name:names.index(0, name)].decode(), size)
    return out


def check_targets(body, start, data, secs, syms=None):
    rel = relative(data, secs)
    for off, slot, part in GOT:
        require(body[off - 2:off] == b"\xff\x15", "GOT call opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == slot and rel.get(slot) in (0x421a520, 0x421a3c0), "target GOT slot")
        else:
            require(part in syms[rel[d]][0], "probe GOT target")
    for off, va, n, name, k in DATA:
        d = dest(body, start, off)
        if syms is None:
            require(d == va, "target data address")
        require(read(data, secs, d, n) == CONSTS[name][k:k + n], "address bytes")
    for off, va, part in CALLS:
        require(body[off - 1] == 0xe8, "call opcode")
        d = dest(body, start, off)
        require(d == va if syms is None else part in syms[d][0], "call target")


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fde, = [r for r in eh_frame_records(data, secs)[1] if r["start"] == START]
    require(fde["end"] == END, "FDE changed")
    body = read(data, secs, START, END - START)
    check_targets(body, START, data, secs)
    return body, fde


def build(path):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release/admit_probe").read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    (va, (name, size)), = [(v, x) for v, x in syms.items() if "admit_probe5admit" in x[0]]
    require(size == END - START, "size %d" % size)
    body = read(data, secs, va, size)
    check_targets(body, va, data, secs, syms)
    rows = [dict(offset=o, width=4, type=41, addend=-4, target_va=hex(s)) for o, s, _ in GOT]
    rows += [dict(offset=o, width=4, type=2, addend=-4, target_va=hex(v)) for o, v, _, _, _ in DATA]
    rows += [dict(offset=o, width=4, type=4, addend=-4, target_va=hex(v)) for o, v, _ in CALLS]
    return body, sorted(rows, key=lambda r: r["offset"])


def measure(body, captured, fde, rows):
    result = compare(body, captured, rows)
    require(result["relocation_qualified"], "non-relocation difference")
    rejected = 0
    for off in [0, 0x10, 0x100, 0x1f0, 0x267]:
        bad = bytearray(captured)
        bad[off] ^= 1
        require(not compare(body, bad, rows)["relocation_qualified"], "missed mutation")
        rejected += 1
    for k in range(len(rows)):
        if all(body[r] == captured[r] for r in range(rows[k]["offset"], rows[k]["offset"] + 4)):
            continue
        require(not compare(body, captured, rows[:k] + rows[k + 1:])["relocation_qualified"], "missing mask")
        rejected += 1
    toml = (HERE / "probe/Cargo.toml").read_text()
    report = dict(target_sha256=SHA, fde=fde, cargo=CARGO, profile=toml[toml.index("[profile.release]"):].strip(),
                  builds=2, rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  relocations=rows, target_body_sha256=digest(captured), source_body_sha256=digest(body),
                  comparison=result, rejected_mutations=rejected)
    return (json.dumps(report, indent=2, sort_keys=True) + "\n").encode(), result


def verify_layout(linked, archived, report):
    # Only these two measured link products are supported. The eight GOT
    # and data displacements move together. Both direct calls stay fixed.
    require(digest(archived) == "f9b1c8088f81f560969e8b18e2ca8ab1b9c7006ea5c9440da37d916af33dea7e",
            "archived probe drift")
    if linked == archived:
        return
    require(digest(linked) == "b20d54e3d67b504da12b024746d743d03cf3ac7283d5d829e5426cd80b166a60",
            "unrecognized probe layout")
    for fields, shift in ((GOT + DATA, -16), (CALLS, 0)):
        for off, *_ in fields:
            require(dest(linked, 0, off) - dest(archived, 0, off) == shift, "probe displacement drift")
    require(digest(report) == "856e09402de92cfcf2b071d2c9187f9d7c97b8490a304eea14a46ba4d9ee068a",
            "linked comparison drift")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    captured, fde = target()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, rows = build(Path(tmp) / "first")
        second, _ = build(Path(tmp) / "second")
        require(body == second, "build drift")
    report, result = measure(body, captured, fde, rows)
    if not args.write:
        archived = (HERE / "body.bin").read_bytes()
        verify_layout(body, archived, report)
        if body != archived:
            print("verified second linked layout", digest(body))
            # Replay the original comparisons and negative controls too.
            report, _ = measure(archived, captured, fde, rows)
            body = archived
    for name, value in [("records.json", report), ("body.bin", body)]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    print(json.dumps([result["bytes"], result["equal_non_relocation_bytes"], result["non_relocation_bytes"]], sort_keys=True))


if __name__ == "__main__":
    main()
