"""RE-010 #3914: rebuild the node #115 named-agent erase 0x3be79a0 twice, compare bytes and check every
relocation destination on both sides. Never runs either ELF."""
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
sys.path.insert(0, str(HERE.parent / "RE-010-node115-agent-erase-partial"))
from erase_links import prove_links, unwind, verify_archive
from byte_progress import compare, digest, require
require = (lambda ok, message, _r=require: _r(bool(ok), message))  # noqa: E731; byte_progress.require takes an exact bool since bad2042874
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release"]
START, END = 0x3be79a0, 0x3be7e79
SYMBOL = "Tracker5erase"
# (offset, type, target address, target meaning, probe symbol or bytes)
# type 4: direct call; 41/42: GOT slot (function address or dynamic symbol); 2: PC-relative data
FIELDS = [
    (0x041, 4, 0x4717440, 0x4717440, "IndexMap$LT$K$C$V$C$S$GT$4hash"),
    (0x08e, 4, 0x3ee6c20, 0x3ee6c20, "RawTable$LT$T$C$A$GT$4find"),
    (0x116, 4, 0x3ec6620, 0x3ec6620, "13insert_unique"),
    (0x174, 42, 0x64df9f8, "bcmp", "bcmp"),
    (0x1f0, 41, 0x64df568, "memmove", "memmove"),
    (0x267, 2, 0x458e08, struct.pack("<d", 6.0), None),
    (0x26d, 41, 0x64e0f70, 0x15ed960, "5found7seconds"),
    (0x2c7, 41, 0x64e0f78, 0x162a9a0, "22overflowing_add_signed"),
    (0x339, 41, 0x64e0aa0, 0x16290d0, "9NaiveDate8add_days"),
    (0x383, 2, 0x4679d0, struct.pack("<iII", 0x7fffd6de, 86399, 999999999), None),
    (0x3b9, 4, 0x3900d60, 0x3900d60, "BTreeMap$LT$K$C$V$C$A$GT$6insert"),
    (0x3f9, 4, 0x4717440, 0x4717440, "IndexMap$LT$K$C$V$C$S$GT$4hash"),
    (0x422, 4, 0x3eca790, 0x3eca790, "11insert_full"),
    (0x446, 4, 0x392ffe0, 0x392ffe0, "BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop"),
    (0x46d, 41, 0x64df4a0, None, "je_sdallocx"),
    (0x47c, 2, 0x6493b60, "location", None),
    (0x485, 41, 0x64df620, None, "panic_bounds_check"),
    (0x48c, 2, 0x6493b60, "location", None),
    (0x492, 41, 0x64df620, None, "panic_bounds_check"),
    (0x499, 2, 0x64764e0, ("l1/src/agent_tracker.rs", 137, 48), None),
    (0x4a2, 41, 0x64df6d8, None, "6remove13assert_failed"),
    (0x4b4, 4, 0x392ffe0, 0x392ffe0, "BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop"),
    (0x4c7, 41, 0x64df4a0, None, "je_sdallocx"),
    (0x4cf, 4, 0x63f0a50, "plt", "plt"),
    (0x4d5, 41, 0x64df4c0, None, "panic_in_cleanup"),
]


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


def check(body, start, data, secs, syms=None):
    """Destinations of all fields: exact addresses in the target, symbols or constants in the probe."""
    dyn = dynamic(data, secs)
    plt = [s for s in secs if s["name"] in (".plt", ".plt.sec")]
    for off, kind, want, meaning, part in FIELDS:
        d = start + off + 4 + struct.unpack_from("<i", body, off)[0]
        what = "field +0x%x" % off
        require(syms is not None or d == want, what + " target address")
        if kind == 4:
            if part == "plt":
                require(any(s["address"] <= d < s["address"] + s["size"] for s in plt), what + " PLT")
            elif syms is not None:
                require(any(part in n for n, _ in syms[d]), what + " call")
        elif kind in (41, 42):
            got = dyn[d]
            if syms is None:
                require(got == meaning if meaning is not None else isinstance(got, int), what + " GOT")
            else:
                require(got == part if isinstance(got, str) else any(part in n for n, _ in syms[got]), what + " GOT")
        elif isinstance(meaning, bytes):
            require(read(data, secs, d, len(meaning)) == meaning, what + " constant")
        else:
            path, line, column = location(data, secs, dyn, d)
            require(path.endswith(".rs") and line and column, what + " Location")
            if syms is None and meaning != "location":
                require(path.endswith(meaning[0]) and (line, column) == meaning[1:], what + " source line")


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fde, = [r for r in eh_frame_records(data, secs)[1] if r["start"] == START]
    require(fde["end"] == END, "FDE changed")
    body = read(data, secs, START, END - START)
    unwind(data, secs, 0x63f0a50)
    check(body, START, data, secs)
    return body, fde


def build(path):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release/agent_erase_probe").read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    (va, size), = [(v, s) for v, x in syms.items() for n, s in x if SYMBOL in n]
    require(size == END - START, "size %d" % size)
    body = read(data, secs, va, size)
    check(body, va, data, secs, syms)
    return body


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    captured, fde = target()
    rows = [dict(offset=o, width=4, type=k, addend=-4, target_va=hex(v)) for o, k, v, _, _ in FIELDS]
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body = build(Path(tmp) / "first")
        require(body == build(Path(tmp) / "second"), "build drift")
        links = prove_links(HERE, Path(tmp) / "first", Path(tmp) / "second",
                            body, rows, SYMBOL, CARGO, partial=False)
    result = compare(body, captured, rows)
    require(result["relocation_qualified"], "non-relocation difference")
    rejected = 0
    for off in [0, 0x100, 0x210, 0x3a0, 0x4c0]:
        bad = bytearray(captured)
        bad[off] ^= 1
        require(not compare(body, bad, rows)["relocation_qualified"], "missed mutation")
        rejected += 1
    for k, row in enumerate(rows):
        span = slice(row["offset"], row["offset"] + 4)
        if body[span] != captured[span]:
            require(not compare(body, captured, rows[:k] + rows[k + 1:])["relocation_qualified"], "missing mask")
            rejected += 1
    toml = (HERE / "probe/Cargo.toml").read_text()
    profile = toml[toml.index("[profile.release]"):toml.index("[patch")].strip()
    report = dict(target_sha256=SHA, fde=fde, cargo=CARGO, profile=profile, builds=2,
                  rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
                  relocations=rows, target_body_sha256=digest(captured), source_body_sha256=digest(body),
                  comparison=result, rejected_mutations=rejected)
    verify_archive(HERE, body, captured, report, links, variant="identity", write=args.write)
    print(json.dumps([result["bytes"], result["equal_non_relocation_bytes"], result["non_relocation_bytes"]], sort_keys=True))


if __name__ == "__main__":
    main()
