""" RE-010 #3914: rebuild the node #115 spot tick-size helper 0x3be2a50 twice and compare bytes. Never runs either ELF."""
import argparse
import json
from pathlib import Path
import struct
import shutil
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
START, END = 0x3be2a50, 0x3be2d77
CALLS = [(0x68, 0x47172c0, "4hash"), (0x76, 0x3ed2180, "12get_index_of")]
GOT = [(0x2f0, 0x64df830, 0x1680c10, "13unwrap_failed"), (0x303, 0x64df620, 0x1680cbf, "18panic_bounds_check"),
       (0x310, 0x64df848, 0x1681e40, "24panic_const_sub_overflow"), (0x323, 0x64df620, 0x1680cbf, "18panic_bounds_check")]
DATA = [(0x2ea, 0x64768d8, 24), (0x2f7, 0x6476678, 24), (0x30a, 0x6476a30, 24), (0x317, 0x6493b30, 24)]
SYMBOL = "tick_probe2tk4tick"
CONTROLS = ["asc_lt", "desc_ge", "seq", "nest_l", "option_helper", "main_minimal"]


def read(data, secs, va, n):
    hit = [s for s in secs if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
           and s["type"] != 8]
    require(len(hit) >= 1, "unmapped 0x%x" % va)
    s = hit[0]
    return data[va - s["address"] + s["offset"]:va - s["address"] + s["offset"] + n]


def table(data, secs, name):
    s, = [s for s in secs if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def relative(data, secs):
    return dict((va, val) for va, kind, val in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")) if kind == 8)


def symbols(data, secs):
    names = table(data, secs, ".strtab")
    out = dict()
    for name, info, other, shndx, value, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab")):
        if info & 0xf == 2 and size:
            out[value] = (names[name:names.index(0, name)].decode(), size)
    return out


def dest(body, start, off):
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


def check(body, start, data, secs, syms=None):
    rel = relative(data, secs)
    plt = [s for s in secs if s["name"] in (".plt", ".plt.sec")]
    for off, va, part in CALLS:
        require(body[off - 1] == 0xe8, "call opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == va, "target call")
        else:
            require(part in syms[d][0], "probe call")
    for off, slot, fn, part in GOT:
        require(body[off - 2:off] == b"\xff\x15", "GOT call opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == slot and rel.get(d) == fn, "target GOT slot")
        else:
            name = syms[rel[d]][0]
            require(part in name, "probe GOT target")
    locations = []
    for off, va, n in DATA:
        require(body[off - 2] == 0x8d, "lea opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == va, "target Location address")
        path, = struct.unpack("<Q", read(data, secs, d, 8))
        size, line, col = struct.unpack("<QII", read(data, secs, d + 8, 16))
        path = path or rel.get(d)
        locations.append((read(data, secs, path, size).decode(), line, col))
    return locations


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fde, = [r for r in eh_frame_records(data, secs)[1] if r["start"] == START]
    require(fde["end"] == END, "FDE changed")
    body = read(data, secs, START, END - START)
    return body, fde, check(body, START, data, secs)


def build(path, probe=HERE / "probe", exact=True):
    subprocess.run(CARGO + ["--manifest-path", str(probe / "Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release/tick_probe").read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    (va, (name, size)), = [(v, x) for v, x in syms.items() if SYMBOL in x[0]]
    body = read(data, secs, va, size)
    if not exact:
        return body
    require(size == END - START, "size %d" % size)
    return body, check(body, va, data, secs, syms)


def control(name, captured, tmp):
    probe = Path(tmp) / ("probe-" + name)
    shutil.copytree(HERE / "probe", probe)
    dst = "main.rs" if name.startswith("main_") else "tick.rs"
    shutil.copy(HERE / "controls" / (name + ".rs"), probe / "src" / dst)
    body = build(Path(tmp) / ("t-" + name), probe, exact=False)
    raw = sum(1 for x, y in zip(body, captured) if x != y) if len(body) == len(captured) else None
    return dict(control=name, size=len(body), target_size=len(captured), raw_differing_bytes=raw)


def measure(body, captured, fde, tlocs, plocs):
    require([l[1:] for l in tlocs[:3]] == [(119, 33), (590, 25), (1055, 9)], "target Location lines")
    require(tlocs[3][0].endswith("indexmap/src/map.rs") and tlocs[3][1:] == (762, 26), "indexmap Location")
    rows = [dict(offset=o, width=4, type=4, addend=-4, target_va=hex(v)) for o, v, _ in CALLS]
    rows += [dict(offset=o, width=4, type=41, addend=-4, target_va=hex(s)) for o, s, _, _ in GOT]
    rows += [dict(offset=o, width=4, type=2, addend=-4, target_va=hex(v)) for o, v, _ in DATA]
    rows.sort(key=lambda r: r["offset"])
    result = compare(body, captured, rows)
    require(result["relocation_qualified"], "non-relocation difference")
    rejected = 0
    for off in [0, 0x40, 0xa5, 0x1f9, 0x300]:
        bad = bytearray(captured)
        bad[off] ^= 1
        require(not compare(body, bad, rows)["relocation_qualified"], "missed mutation")
        rejected += 1
    for k in range(len(rows)):
        if body[rows[k]["offset"]:rows[k]["offset"] + 4] == captured[rows[k]["offset"]:rows[k]["offset"] + 4]:
            continue
        require(not compare(body, captured, rows[:k] + rows[k + 1:])["relocation_qualified"], "missing mask")
        rejected += 1
    toml = (HERE / "probe/Cargo.toml").read_text()
    report = dict(target_sha256=SHA, fde=fde, cargo=CARGO, profile=toml[toml.index("[profile.release]"):].strip(),
                  builds=2, rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  relocations=rows, target_locations=tlocs,
                  probe_location_lines=[list(l[1:]) for l in plocs], target_body_sha256=digest(captured),
                  source_body_sha256=digest(body), comparison=result, rejected_mutations=rejected)
    return (json.dumps(report, indent=2, sort_keys=True) + "\n").encode(), result


def verify_layout(linked, archived, report):
    # Only these two measured link products are supported. The eight GOT
    # and data displacements move together. Both direct calls stay fixed.
    require(digest(archived) == "fcb69a7640e68d353ac1855ebea6eba3eb362009a9ca4c2988e8ef1a812a529f",
            "archived probe drift")
    if linked == archived:
        return
    require(digest(linked) == "1209722dbc2dddac7c9bae3e0474a3ef174f37f7ac9814cfb63b708a311839b4",
            "unrecognized probe layout")
    for fields, shift in ((GOT + DATA, -16), (CALLS, 0)):
        for off, *_ in fields:
            require(dest(linked, 0, off) - dest(archived, 0, off) == shift, "probe displacement drift")
    require(digest(report) == "0adb7fbd10fbcc2d5de8188bbc7626ecd84380213edae1a14751122ef330fe14",
            "linked comparison drift")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    captured, fde, tlocs = target()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, plocs = build(Path(tmp) / "first")
        second, _ = build(Path(tmp) / "second")
        require(body == second, "build drift")
        if args.controls:
            for name in CONTROLS:
                print(json.dumps(control(name, captured, tmp), sort_keys=True))
    report, result = measure(body, captured, fde, tlocs, plocs)
    if not args.write:
        archived = (HERE / "body.bin").read_bytes()
        verify_layout(body, archived, report)
        if body != archived:
            print("verified second linked layout", digest(body))
            # Replay the original comparisons and negative controls too.
            report, _ = measure(archived, captured, fde, tlocs, plocs)
            body = archived
    for name, value in [("records.json", report), ("body.bin", body)]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    print(json.dumps([result["bytes"], result["equal_non_relocation_bytes"], result["non_relocation_bytes"]], sort_keys=True))


if __name__ == "__main__":
    main()
