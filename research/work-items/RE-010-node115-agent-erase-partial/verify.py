""" RE-010 #3914: rebuild the node #115 agent-tracker first-match erase 0x3be79a0 twice and compare bytes (PARTIAL).

Never runs either ELF. The rebuild has the target size (1241 B) and all 25 relocation fields bind to the same callees,
GOT slots and constants, but 10 non-relocation bytes in one 12-byte copy (+0x387..+0x395) still differ. The script
pins that exact difference set, so any improvement or regression changes its output.
"""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE.parent / "RE-010-node115-agent-erase-partial"))
from erase_links import prove_links, unwind, verify_archive
from byte_progress import compare, digest, require
require = (lambda ok, message, _r=require: _r(bool(ok), message))  # noqa: E731; byte_progress.require takes an exact bool since bad2042874
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]
START, END = 0x3be79a0, 0x3be7e79
SYMBOL = "erase_3be79a0"
BIN = "hl_l1s_agerase_bin"
CALLS = [(0x41, 0x4717440, "4hash"), (0x8e, 0x3ee6c20, "4find"), (0x116, 0x3ec6620, "13insert_unique"),
         (0x3b9, 0x3900d60, "6insert"), (0x3f9, 0x4717440, "4hash"), (0x422, 0x3eca790, "11insert_full"),
         (0x446, 0x392ffe0, "4drop"), (0x4b4, 0x392ffe0, "4drop")]
PLT = [(0x4cf, 0x63f0a50)]
GOT = [(0x26d, 0x64e0f70, 0x15ed960, "duration_from_secs_f64"), (0x2c7, 0x64e0f78, 0x162a9a0, "overflowing_add_signed"),
       (0x339, 0x64e0aa0, 0x16290d0, "8add_days"), (0x46d, 0x64df4a0, 0x635de30, "sdallocx"),
       (0x485, 0x64df620, 0x1680cbf, "panic_bounds_check"), (0x492, 0x64df620, 0x1680cbf, "panic_bounds_check"),
       (0x4a2, 0x64df6d8, 0x141e31e, "remove13assert_failed"), (0x4c7, 0x64df4a0, 0x635de30, "sdallocx"),
       (0x4d5, 0x64df4c0, 0x1680cab, "panic_in_cleanup")]
GLOB = [(0x174, b"\x4c\x8b\x2d", 0x64df9f8, "bcmp"), (0x1f0, b"\xff\x15", 0x64df568, "memmove")]
CONST = [(0x267, b"\xf2\x0f\x10\x05", 0x458e08, struct.pack("<d", 6.0)),
         (0x383, b"\x48\x8d\x05", 0x4679d0, bytes.fromhex("ded6ff7f7f510100ffc99a3b"))]
LOCS = [(0x47c, 0x6493b60), (0x48c, 0x6493b60), (0x499, 0x64764e0)]
EXPECTED_DIFF = [903, 904, 906, 907, 908, 909, 910, 912, 913, 917]


def read(data, secs, va, n):
    hit = [s for s in secs if s["address"] and s["address"] <= va and va + n <= s["address"] + s["size"]
           and s["type"] != 8]
    require(len(hit) >= 1, "unmapped 0x%x" % va)
    s = hit[0]
    return data[va - s["address"] + s["offset"]:va - s["address"] + s["offset"] + n]


def table(data, secs, name):
    s, = [s for s in secs if s["name"] == name]
    return data[s["offset"]:s["offset"] + s["size"]]


def relocs(data, secs):
    rel, glob = dict(), dict()
    dyn = table(data, secs, ".dynsym")
    names = table(data, secs, ".dynstr")
    for va, info, add in struct.iter_unpack("<QQq", table(data, secs, ".rela.dyn")):
        if info & 0xffffffff == 8:
            rel[va] = add
        elif info & 0xffffffff == 6:
            name = struct.unpack_from("<I", dyn, (info >> 32) * 24)[0]
            glob[va] = names[name:names.index(0, name)].decode()
    return rel, glob


def symbols(data, secs):
    names = table(data, secs, ".strtab")
    out = dict()
    for name, info, other, shndx, value, size in struct.iter_unpack("<IBBHQQ", table(data, secs, ".symtab")):
        if info & 0xf == 2 and size:
            out[value] = (names[name:names.index(0, name)].decode(), size)
    return out


def dest(body, start, off):
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


def location(data, secs, rel, va):
    path, = struct.unpack("<Q", read(data, secs, va, 8))
    path = path or rel.get(va)
    size, line, col = struct.unpack("<QII", read(data, secs, va + 8, 16))
    return read(data, secs, path, size).decode(), line, col


def check(body, start, data, secs, syms=None):
    """Every relocation field: opcode, then the exact target VA (target) or the callee symbol/content (probe)."""
    rel, glob = relocs(data, secs)
    plt = [s for s in secs if s["name"] in (".plt", ".plt.sec")]
    for off, va, part in CALLS:
        require(body[off - 1] == 0xe8, "call opcode")
        d = dest(body, start, off)
        require(d == va if syms is None else part in syms[d][0], "call +0x%x" % off)
    for off, va in PLT:
        require(body[off - 1] == 0xe8, "call opcode")
        d = dest(body, start, off)
        require(d == va if syms is None else any(s["address"] <= d < s["address"] + s["size"] for s in plt),
                "PLT +0x%x" % off)
    for off, slot, fn, part in GOT:
        require(body[off - 2:off] == b"\xff\x15", "GOT call opcode")
        d = dest(body, start, off)
        require(d == slot and rel.get(d) == fn if syms is None else part in syms[rel[d]][0], "GOT +0x%x" % off)
    for off, op, slot, part in GLOB:
        require(body[off - len(op):off] == op, "GOT load opcode")
        d = dest(body, start, off)
        require(glob.get(d) == part, "GLOB_DAT +0x%x" % off)
        if syms is None:
            require(d == slot, "target GLOB_DAT slot")
    for off, op, va, value in CONST:
        require(body[off - len(op):off] == op, "constant opcode")
        d = dest(body, start, off)
        require(read(data, secs, d, len(value)) == value, "constant +0x%x" % off)
        if syms is None:
            require(d == va, "target constant")
    locs = []
    for off, va in LOCS:
        require(body[off - 3:off] == b"\x48\x8d\x15", "Location lea opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == va, "target Location")
        locs.append(location(data, secs, rel, d))
    return locs


def rows():
    out = [dict(offset=o, width=4, type=4, addend=-4, target_va=hex(v)) for o, v, _ in CALLS]
    out += [dict(offset=o, width=4, type=4, addend=-4, target_va=hex(v)) for o, v in PLT]
    out += [dict(offset=o, width=4, type=41, addend=-4, target_va=hex(s)) for o, s, _, _ in GOT]
    out += [dict(offset=o, width=4, type=42, addend=-4, target_va=hex(s)) for o, _, s, _ in GLOB]
    out += [dict(offset=o, width=4, type=2, addend=-4, target_va=hex(v)) for o, _, v, _ in CONST]
    out += [dict(offset=o, width=4, type=2, addend=-4, target_va=hex(v)) for o, v in LOCS]
    return sorted(out, key=lambda r: r["offset"])


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fde, = [r for r in eh_frame_records(data, secs)[1] if r["start"] == START]
    require(fde["end"] == END, "FDE changed")
    body = read(data, secs, START, END - START)
    unwind(data, secs, 0x63f0a50)
    return body, fde, check(body, START, data, secs)


def build(path):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "harness/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release" / BIN).read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    (va, (name, size)), = [(v, x) for v, x in syms.items() if SYMBOL in x[0]]
    body = read(data, secs, va, size)
    require(size == END - START, "size %d" % size)
    return body, check(body, va, data, secs, syms)


def recorded_probe_locations(locations):
    """Reconcile only the known checkout prefix; preserve the archived record."""
    suffix = "src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map/core/entry.rs"
    result = list(locations)
    for index in (0, 1):
        path, line, column = result[index]
        require(path == str(ROOT / suffix), "unexpected probe Location path")
        result[index] = ("/home/user/hl/" + suffix, line, column)
    return result


def main():
    write = "--write" in sys.argv
    captured, fde, tlocs = target()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, plocs = build(Path(tmp) / "first")
        second, second_locs = build(Path(tmp) / "second")
        require(body == second and plocs == second_locs, "build drift")
        links = prove_links(HERE, Path(tmp) / "first", Path(tmp) / "second",
                            body, rows(), SYMBOL, CARGO, partial=True)
    require(tlocs[2][0] == "l1/src/agent_tracker.rs" and tlocs[2][1:] == (137, 48), "target remove Location")
    require([l[1:] for l in plocs[:2]] == [l[1:] for l in tlocs[:2]], "indexmap bounds-check Location line/col")
    table_rows = rows()
    result = compare(body, captured, table_rows)
    require(not result["relocation_qualified"], "now matches: promote this packet to an identity packet")
    require(result["non_relocation_difference_offsets"] == EXPECTED_DIFF, "difference set changed %r"
            % result["non_relocation_difference_offsets"])
    toml = (HERE / "harness/Cargo.toml").read_text()
    report = dict(target_sha256=SHA, fde=fde, cargo=CARGO, status="partial",
                  profile=toml[toml.index("[profile.release]"):toml.index("[patch")].strip(), builds=2,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  relocations=table_rows, target_locations=tlocs, probe_locations=recorded_probe_locations(plocs),
                  target_body_sha256=digest(captured), source_body_sha256=digest(body), comparison=result)
    verify_archive(HERE, body, captured, report, links, variant="partial", write=write)
    print(json.dumps([result["bytes"], result["equal_non_relocation_bytes"], result["non_relocation_bytes"]], sort_keys=True))


if __name__ == "__main__":
    main()
