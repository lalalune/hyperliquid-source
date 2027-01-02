"""RE-012 static singleton removal, run from repository root."""
from pathlib import Path
import sys
import struct
import re

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/"info-api-role-aux-buffers"))
from compare import run, frames, rel, edge, record, section, cfi, elf, text, sha


def binding(slot, value):
    row, = [s for s in rel.splitlines() if s.startswith(f"{slot:016x} ")]
    print(row)
    if not (row.split()[2:] == ["R_X86_64_RELATIVE", f"{value:x}"]):
        raise AssertionError()


def build(root, src, level):
    out = root/src.stem
    out.mkdir(exist_ok=True)
    deps = root/"target/x86_64-unknown-linux-gnu/release/deps"
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    print("lock", sha((root/"h/Cargo.lock").read_bytes()), lib.name, "opt", level)
    obj = out/f"opt{level}.o"
    run("rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", f"-Copt-level={level}",
        "-Ccodegen-units=1", "--emit=obj", "-L", f"dependency={deps}",
        "--extern", f"tikv_jemallocator={lib}", src, "-o", obj)
    return obj


def compare(obj, name, start, end, expected):
    target = text(start, end-start)
    tf = record(frames, start, end)
    raw = section(obj, ".text."+name, obj.parent)
    print(name, "target", sha(target), target.hex(), "raw", sha(raw), raw.hex())
    sym, = [s for s in run("readelf", "-sW", obj).splitlines() if s.endswith(" "+name)]
    print(sym)
    if not (sym.split()[1:4] == ["0000000000000000", str(end-start), "FUNC"]):
        raise AssertionError()
    if not (len(raw) == end-start):
        raise AssertionError()
    rows = run("readelf", "-rW", obj)
    frame, = [s for s in rows.split("'.rela.eh_frame'")[1].splitlines()
              if s.endswith(" .text."+name+" + 0")]
    off = int(frame.split()[0], 16)-8
    sf, = [r for r in run("readelf", "-wf", obj).split("\n\n") if r.startswith(f"{off:08x} ")]
    print(frame, sf.splitlines()[0], cfi(tf))
    if not (f"pc={0:016x}..{len(raw):016x}" in sf and cfi(tf) == cfi(sf)):
        raise AssertionError()
    fields = rows.split("'.rela.text."+name+"'")[1].split("\n\n")[0].splitlines()[2:]
    placed = bytearray(raw)
    for line, (pos, kind, pattern, dest) in zip(fields, expected, strict=True):
        at, _, typ, _, symbol, sign, add = line.split()
        print(line, "=>", hex(dest))
        if not (int(at, 16) == pos and typ == "R_X86_64_"+kind):
            raise AssertionError()
        if not (re.fullmatch(pattern, symbol) and sign+add == "-4"):
            raise AssertionError()
        if not (raw[pos:pos+4] == bytes(4)):
            raise AssertionError()
        struct.pack_into("<i", placed, pos, dest-4-start-pos)
    print("placed", sha(placed), placed.hex())
    print("raw/placed/total", *(sum(x==y for x,y in zip(t,target)) for t in (raw,placed)), len(raw))
    if not (placed == target):
        raise AssertionError()
    for i in range(len(raw)):
        bad = placed.copy()
        bad[i] ^= 1
        if not (bad != target):
            raise AssertionError()
    print("low-bit changes rejected", len(raw))
    return raw


if __name__ == "__main__":
    for site in [0x4e50dc4, 0x4e514a7]:
        edge(site, "ff15", 0x64e10a0)
    binding(0x64e10a0, 0x1570bf0)
    record(frames, 0x1570bf0, 0x1570d4b)
    edge(0x1570c51, "488d3d", 0x64ffe68)
    edge(0x1570c60, "e8", 0x153aa70)
    record(frames, 0x156eeb0, 0x156ef90)
    edge(0x153ab71, "e8", 0x156eeb0)
    edge(0x156eed2, "e8", 0x149dfc0)
    record(frames, 0x149dfc0, 0x149e24d)
    binding(0x64df4a0, 0x635de30)
    row, = [s for s in rel.splitlines() if s.startswith("00000000064dfb50 ")]
    print(row)
    if not ("GLOB_DAT" in row and "memcmp@GLIBC_2.2.5" in row):
        raise AssertionError()
    copies = []
    src = here/"unique.rs"
    for root in map(Path, sys.argv[1:]):
        obj = build(root, src, 2)
        raw = compare(obj, "release", 0x153aa70, 0x153abaa, [
            (128, "GOTPCREL", "memcmp", 0x64dfb50),
            (258, "PLT32", r"\.text\._ZN5alloc11collections5btree3map5entry30OccupiedEntry.*9remove_kv17h[0-9a-f]{16}E", 0x156eeb0),
            (286, "GOTPCREL", "_rjem_sdallocx", 0x64df4a0)])
        helper, = [s for s in run("nm", "-S", obj).splitlines() if "9remove_kv17h" in s]
        print("unmatched helper", helper, "target length", 224)
        other = section(build(root, src, 3), ".text.release", obj.parent)
        print("opt3", other.hex())
        diff = [i for i,(a,b) in enumerate(zip(other,raw)) if a!=b]
        print("opt3 differences", diff)
        if not (len(other) == len(raw) and len(diff) == 18):
            raise AssertionError()
        copies.append(raw)
    if not (len(copies) == 2 and copies[0] == copies[1]):
        raise AssertionError()
