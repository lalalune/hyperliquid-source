""" RE-010 #3914: rebuild the node #115 ladder builder 0x38bddf0 twice and compare bytes. Never runs either ELF."""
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
START, END = 0x38bddf0, 0x38be029
CALLS = [(0x26, 0x3be2a50, "10price_tick"), (0x162, 0x3be2a50, "10price_tick"), (0x235, 0x63f0a50, None)]
GOT = [(0x90, 0x64e6168, 0x43bbf00, "8grow_one"), (0xe4, 0x64e1890, 0x63efe40, "round"),
       (0x22d, 0x64df4a0, 0x635de30, "_rjem_sdallocx")]
DATA = [(0xc2, 0x451210, 16), (0xca, 0x450170, 16), (0xde, 0x459390, 8), (0xf4, 0x459010, 8), (0xfe, 0x459090, 8),
        (0x10c, 0x459090, 8), (0x124, 0x459360, 8), (0x148, 0x458d58, 8)]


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
        elif part is None:
            require(any(s["address"] <= d < s["address"] + s["size"] for s in plt), "probe PLT")
        else:
            require(part in syms[d][0], "probe call")
    for off, slot, fn, part in GOT:
        require(body[off - 2:off] == b"\xff\x15", "GOT call opcode")
        d = dest(body, start, off)
        if syms is None:
            require(d == slot and rel.get(d) == fn, "target GOT slot")
        else:
            name = syms[rel[d]][0]
            require(name == part if part in ("round", "_rjem_sdallocx") else part in name, "probe GOT target")
    consts = []
    for off, va, n in DATA:
        d = dest(body, start, off)
        if syms is None:
            require(d == va, "target constant address")
        consts.append(read(data, secs, d, n))
    return consts


def target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    secs = sections(data)
    fde, = [r for r in eh_frame_records(data, secs)[1] if r["start"] == START]
    require(fde["end"] == END, "FDE changed")
    body = read(data, secs, START, END - START)
    return body, fde, check(body, START, data, secs)


def build(path):
    subprocess.run(CARGO + ["--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", str(path)],
                   check=True, capture_output=True)
    data = (path / "release/ladder_probe").read_bytes()
    secs = sections(data)
    syms = symbols(data, secs)
    (va, (name, size)), = [(v, x) for v, x in syms.items() if "ladder_probe15generate_ladder" in x[0]]
    require(size == END - START, "size %d" % size)
    body = read(data, secs, va, size)
    return body, check(body, va, data, secs, syms)


def compare_body(body, captured, fde, tconsts):
    rows = [dict(offset=o, width=4, type=4, addend=-4, target_va=hex(v)) for o, v, _ in CALLS]
    rows += [dict(offset=o, width=4, type=41, addend=-4, target_va=hex(s)) for o, s, _, _ in GOT]
    rows += [dict(offset=o, width=4, type=2, addend=-4, target_va=hex(v)) for o, v, _ in DATA]
    rows.sort(key=lambda r: r["offset"])
    result = compare(body, captured, rows)
    require(result["relocation_qualified"], "non-relocation difference")
    rejected = 0
    for off in [0, 0x40, 0x104, 0x200, 0x234]:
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
                  relocations=rows, constants=[c.hex() for c in tconsts], target_body_sha256=digest(captured),
                  source_body_sha256=digest(body), comparison=result, rejected_mutations=rejected)
    return (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()


def check_layout(body, saved):
    require(digest(saved) == "8088baca332f550466e63d27f14557004a5023f4ab0f0532ed1c307ab00e7493",
            "archived ladder changed")
    if body == saved:
        return
    require(digest(body) == "6361f004e38135d635b220011171623923efff7fc8e69f7bed934a45097ce621",
            "unknown ladder link layout")
    for off, *_ in CALLS + GOT + DATA:
        delta = 0 if off in (0x26, 0x162) else -16
        require(dest(body, 0, off) - dest(saved, 0, off) == delta, "displacement drift")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    captured, fde, tconsts = target()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        body, pconsts = build(Path(tmp) / "first")
        second, _ = build(Path(tmp) / "second")
        require(body == second, "build drift")
    require(tconsts == pconsts, "constant bytes differ")
    report = compare_body(body, captured, fde, tconsts)
    if not args.write or (HERE / "body.bin").exists():
        saved = (HERE / "body.bin").read_bytes()
        check_layout(body, saved)
        if body != saved:
            # Retain both full comparisons. Their only report difference is
            # the source digest. The registered body remains the original.
            archived = compare_body(saved, captured, fde, tconsts)
            prior = json.loads(archived)
            require(json.loads(report) == dict(prior, source_body_sha256=digest(body)),
                    "linked ladder comparison changed")
            print("verified alternate ladder link", digest(body))
            report, body = archived, saved
    for name, value in [("records.json", report), ("body.bin", body)]:
        path = HERE / name
        if args.write:
            path.write_bytes(value)
        require(path.read_bytes() == value, "drift in " + name)
    result = json.loads(report)["comparison"]
    print(json.dumps([result["bytes"], result["equal_non_relocation_bytes"], result["non_relocation_bytes"]], sort_keys=True))


if __name__ == "__main__":
    main()
