""" RE-010 #3914: rebuild the node #115 base-token entry notional read 0x3c118e0 twice and compare bytes. Never runs either ELF."""
import argparse
import json
import re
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
START, END = 0x3c118e0, 0x3c11a62
CALLS = [(0x2d, 0x4716cc0, "IndexMap$LT$K$C$V$C$S$GT$3get"), (0xda, 0x45584b0, "16binary_search_by")]
GOT = [(0x163, 0x64df9f0, 0x5c87d50, "4Once4call"), (0x17e, 0x64df620, 0x1680cbf, "18panic_bounds_check")]
GLOB = []
DATA = [(0x152, 0x6476b48, 24), (0x172, 0x6476678, 24)]
STRINGS = []
LAZY = [(0x45, 0x64fd958), (0x12f, 0x64fd958)]
ONCE = [(0x33, 0x8b, 0x64fd9a8), (0x144, 0x8d, 0x64fd9a8)]
VTABLE = [(0x14b, 0x6476b20)]
SYMBOL = "base_entry_ntl_3c118e0"
CONTROLS = ["direct_get"]
LAZY_INIT = 0x3d25c00
SLOT = 0x64e5b68
CALLERS = [0x241acaf, 0x2c25b7f, 0x555b5aa, 0x555c76a, 0x593c6e6, 0x593d376]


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


def glob_dat(data, secs):
    dyn = table(data, secs, ".dynsym")
    names = table(data, secs, ".dynstr")
    out = dict()
    for va, info, _ in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")):
        if info & 0xffffffff == 6:
            name = struct.unpack_from("<I", dyn, (info >> 32) * 24)[0]
            out[va] = names[name:names.index(0, name)].decode()
    return out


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
            require(part in syms[rel[d]][0], "probe GOT target")
    glob = glob_dat(data, secs)
    for off, slot, part in GLOB:
        require(body[off - 2:off] == b"\xff\x15", "GOT call opcode")
        d = dest(body, start, off)
        require(glob.get(d, "").startswith(part), "memcmp GLOB_DAT slot")
        if syms is None:
            require(d == slot, "target memcmp slot")
    for off, va, text in STRINGS:
        require(body[off - 2] == 0x8d, "lea opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == va, "target string address")
        require(read(data, secs, d, len(text)) == text, "message text")
    for off, va in LAZY:
        require(body[off - 2] == 0x8d, "lea opcode")
        d = dest(body, start, off)
        require(d == dest(body, start, LAZY[0][0]), "one LazyLock static")
        if syms is None:
            require(d == va and rel.get(d) == LAZY_INIT, "target LazyLock static and init pointer")
        else:
            require("7default" in syms[rel[d]][0], "probe LazyLock init is Default::default")
    for off, op, va in ONCE:
        require(body[off - 2] == op, "Once state opcode")
        d = dest(body, start, off)
        require(d == dest(body, start, LAZY[0][0]) + 0x50, "Once state at LazyLock +0x50")
        if syms is None:
            require(d == va, "target Once state")
    for off, va in VTABLE:
        require(body[off - 2] == 0x8d, "lea opcode")
        d = dest(body, start, off)
        require(struct.unpack("<3Q", read(data, secs, d, 24)) == (0, 8, 8), "closure vtable header")
        require(d + 0x18 in rel and d + 0x20 in rel, "closure vtable call slots")
        if syms is None:
            require(d == va, "target closure vtable")
    locations = []
    for off, va, n in DATA:
        require(body[off - 2] == 0x8d, "lea opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == va, "target Location address")
        path, = struct.unpack("<Q", read(data, secs, d, 8))
        path = path or rel.get(d)
        size, line, col = struct.unpack("<QII", read(data, secs, d + 8, 16))
        locations.append((read(data, secs, path, size).decode(), line, col))
    return locations


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fde, = [r for r in eh_frame_records(data, secs)[1] if r["start"] == START]
    require(fde["end"] == END, "FDE changed")
    body = read(data, secs, START, END - START)
    require(relative(data, secs).get(SLOT) == START, "slot 0x64e5b68 holds the function")
    text, = [s for s in secs if s["name"] == ".text"]
    code = data[text["offset"]:text["offset"] + text["size"]]
    callers = [text["address"] + m.start() for m in re.finditer(re.escape(b"\xff\x15"), code)
               if text["address"] + m.start() + 6 + struct.unpack_from("<i", code, m.start() + 2)[0] == SLOT]
    require(callers == CALLERS, "indirect callers %r" % callers)
    return body, fde, check(body, START, data, secs)


def build(path, probe=HERE / "harness", exact=True, env=None):
    subprocess.run(CARGO + ["--manifest-path", str(probe / "Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True, env=env)
    data = (path / "release/hl_l1s_entry_ntl_bin").read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    (va, (name, size)), = [(v, x) for v, x in syms.items() if SYMBOL in x[0]]
    body = read(data, secs, va, size)
    if not exact:
        return body
    require(size == END - START, "size %d" % size)
    return body, check(body, va, data, secs, syms)


def control(name, captured, tmp):
    probe = HERE / (".control-" + name)
    shutil.rmtree(probe, ignore_errors=True)
    shutil.copytree(HERE / "harness", probe, ignore=shutil.ignore_patterns("target"))
    shutil.copy(HERE / "controls" / (name + ".rs"), probe / "l1" / "src" / "lib.rs")
    try:
        body = build(Path(tmp) / ("t-" + name), probe, exact=False)
    finally:
        shutil.rmtree(probe, ignore_errors=True)
    raw = sum(1 for x, y in zip(body, captured) if x != y) if len(body) == len(captured) else None
    return dict(control=name, size=len(body), target_size=len(captured), raw_differing_bytes=raw)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    captured, fde, tlocs = target()
    print(json.dumps(dict(slot=hex(SLOT), indirect_callers=[hex(c) for c in CALLERS])))
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, plocs = build(Path(tmp) / "first")
        second, _ = build(Path(tmp) / "second")
        require(body == second, "build drift")
        if args.controls:
            for name in CONTROLS:
                print(json.dumps(control(name, captured, tmp)))
    once_rs = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"
    require(tlocs == [(once_rs, 219, 20), ("l1/src/spot_meta.rs", 590, 25)], "target Location")
    require(plocs[0][0].endswith("/library/std/src/sync/once.rs") and plocs[0][1:] == tlocs[0][1:], "probe Once Location")
    rows = [dict(offset=o, width=4, type=4, addend=-4, target_va=hex(v)) for o, v, _ in CALLS]
    rows += [dict(offset=o, width=4, type=41, addend=-4, target_va=hex(s)) for o, s, _, _ in GOT]
    rows += [dict(offset=o, width=4, type=41, addend=-4, target_va=hex(s)) for o, s, _ in GLOB]
    rows += [dict(offset=o, width=4, type=2, addend=-4, target_va=hex(v)) for o, v, _ in DATA + STRINGS]
    rows += [dict(offset=o, width=4, type=2, addend=-4, target_va=hex(v)) for o, v in LAZY + VTABLE]
    rows += [dict(offset=o, width=4, type=2, addend=-4, target_va=hex(v)) for o, _, v in ONCE]
    rows.sort(key=lambda r: r["offset"])
    def report_for(body):
        result = compare(body, captured, rows)
        require(result["relocation_qualified"], "non-relocation difference")
        rejected = 0
        for off in [0, 0x40, 0xa5, 0x110, 0x170]:
            bad = bytearray(captured)
            bad[off] ^= 1
            require(not compare(body, bad, rows)["relocation_qualified"], "missed mutation")
            rejected += 1
        for k in range(len(rows)):
            if body[rows[k]["offset"]:rows[k]["offset"] + 4] == captured[rows[k]["offset"]:rows[k]["offset"] + 4]:
                continue
            require(not compare(body, captured, rows[:k] + rows[k + 1:])["relocation_qualified"], "missing mask")
            rejected += 1
        toml = (HERE / "harness/Cargo.toml").read_text()
        report = dict(target_sha256=SHA, fde=fde, cargo=CARGO, profile=toml[toml.index("[profile.release]"):toml.index("[patch")].strip(),
                      builds=2, rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                      relocations=rows, target_locations=tlocs, got_slot=hex(SLOT),
                      indirect_callers=[hex(c) for c in CALLERS],
                      probe_location_lines=[list(l[1:]) for l in plocs], target_body_sha256=digest(captured),
                      source_body_sha256=digest(body), comparison=result, rejected_mutations=rejected)
        return report, result

    report, result = report_for(body)
    saved = HERE / "body.bin"
    saved = body if args.write and not saved.exists() else saved.read_bytes()
    if body != saved:
        fields = {r["offset"] + i for r in rows for i in range(4)}
        require(len(body) == len(saved) and all(body[i] == saved[i] for i in range(len(body)) if i not in fields),
                "unknown link layout")
        require(all(body[o:o + 4] == saved[o:o + 4] for o, *_ in CALLS), "call displacement drift")
        archived, _ = report_for(saved)
        require(dict(report, source_body_sha256=None) == dict(archived, source_body_sha256=None),
                "linked comparison changed")
        print("verified alternate link", digest(body), "keeping archived body", digest(saved))
        report, result, body = archived, archived["comparison"], saved
    for name, value in [("records.json", (json.dumps(report, indent=2) + "\n").encode()), ("body.bin", body)]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    print(json.dumps([result["bytes"], result["equal_non_relocation_bytes"], result["non_relocation_bytes"]]))


if __name__ == "__main__":
    main()
