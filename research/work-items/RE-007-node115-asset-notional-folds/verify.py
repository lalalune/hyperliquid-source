"""Static RE-007 comparison of the #115 open interest sums and cap test."""
import argparse
import json
import os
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

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = f"research/work-items/{HERE.name}"
HARNESS = PACKET + "/harness"
SOURCES = [HARNESS + "/" + name for name in (
    "Cargo.toml", "Cargo.lock", "src/main.rs", "src/folds.rs")]
FLAGS = "-C save-temps"

# Linked addresses: .text, .data.rel.ro, .rodata and GOT slots.
LOOKUP, NEXT_NODE, DROP_MAP, RESUME = 0x45547e0, 0x3908620, 0x44def00, 0x63f0a50
MAPPED, CACHED = 0x37c0fd0, 0x37c1480
ASSET, MARK, QUANTITY = 0x646e3f8, 0x646e3e0, 0x648ba38
MARK_COPY = 0x648ba20
ERROR_VTABLE = 0x648c598
ADD, MULTIPLY, BOUNDS = 0x64df520, 0x64df870, 0x64df620
UNWRAP, FREE, CLEANUP = 0x64df6a0, 0x64df4a0, 0x64df4c0
SLOTS = {ADD: 0x1681da0, MULTIPLY: 0x1681dc0, BOUNDS: 0x1680cbf, UNWRAP: 0x1680c30,
         FREE: 0x635de30, CLEANUP: 0x1680cab}
ROW = ("l1/src/clearinghouse/oracle/oracle.rs", 433, 18)
LOCATIONS = {ASSET: ("l1/src/asset/pdi.rs", 32, 14), MARK: ROW, MARK_COPY: ROW,
             QUANTITY: ("l1/src/qtys/mod.rs", 847, 1)}
MESSAGE = 0x7d3212
# Read-only operands: the value is compared in the source and the target.
CONSTANTS = {0x459788: struct.pack("<d", 0.9), 0x459010: struct.pack("<d", float("inf")),
             0x459360: struct.pack("<d", 2.0**63), 0x458e50: struct.pack("<d", 2.0**63 - 1024),
             MESSAGE: b"called `Result::unwrap()` on an `Err` value"}
DATA = ".data.rel.ro"


def fold_operands(calls, panics):
    """Relocation offset, kind, addend, source symbol part and destination."""
    rows = [(off, 4, -4, "6search17h", LOOKUP) for off in calls]
    for name, location, slot in [("24panic_const_mul_overflow", ASSET, MULTIPLY),
                                 ("24panic_const_add_overflow", ASSET, ADD),
                                 ("18panic_bounds_check", MARK, BOUNDS)]:
        rows += [(panics, 2, -4, DATA, location), (panics + 6, 9, -4, name, slot)]
        panics += 13
    return rows


def scale_operands(start):
    offsets = [start, start + 8, start + 18, start + 28, start + 47]
    values = [0x459788, 0x459010, 0x459360, 0x459360, 0x458e50]
    return [(off, 2, -4, CONSTANTS[va], va) for off, va in zip(offsets, values)]


AT_CAP = [(0x14d, 4, -4, "6search17h", LOOKUP), (0x26f, 4, -4, "6search17h", LOOKUP),
          *scale_operands(0x2ea), (0x37a, 4, -4, "$GT$8try_fold17h", CACHED),
          *scale_operands(0x39a), (0x3fd, 2, -4, CONSTANTS[MESSAGE], MESSAGE),
          (0x404, 2, -4, DATA, ERROR_VTABLE), (0x40b, 2, -4, DATA, QUANTITY),
          (0x41b, 9, -4, "6result13unwrap_failed", UNWRAP), (0x422, 2, -4, DATA, MARK_COPY),
          (0x42b, 9, -4, "18panic_bounds_check", BOUNDS)]
OPEN_INTEREST = [(0x3c, 4, -4, "$GT$8try_fold17h", MAPPED), (0x9d, 9, -4, "_rjem_sdallocx", FREE),
                 (0xc7, 4, -4, "10dying_next17h", NEXT_NODE),
                 (0xec, 4, -4, "drop_in_place$LT$notionals..folds..AssetMap", DROP_MAP),
                 (0xf4, 4, -4, "_Unwind_Resume", RESUME),
                 (0xfa, 9, -4, "16panic_in_cleanup", CLEANUP)]

# Function, start, end, call sites (direct or through a slot), operand table.
WINDOWS = [("mapped try_fold", MAPPED, 0x37c132d, [0x448110b],
            fold_operands([0x149, 0x296], 0x339)),
           ("cached try_fold", CACHED, 0x37c16e8, [0x4487492, 0x4488769],
            fold_operands([0x1a7], 0x244)),
           ("open_interest", 0x44810d0, 0x44811ce, [0x447abef], OPEN_INTEREST),
           ("at_cap", 0x44883f0, 0x448881f,
            [0x23e2031, 0x2eec9da, 0x2eecb2f, 0x4486970, 0x58f0aa3, 0x58f2f73], AT_CAP)]
# Both folds are Map::try_fold; only the first also searches a price map.
FOLD = "$GT$8try_fold17h"
LOOKUPS = {2: "mapped try_fold", 1: "cached try_fold"}
NAMES = {"5folds13open_interest17h": "open_interest", "5folds6at_cap17h": "at_cap"}


def section(data, s):
    return data[s["offset"]:s["offset"] + s["size"]]


def relocations(data):
    return struct.iter_unpack("<QQq", data)


def functions(directory):
    """Body and operands of each function after ThinLTO."""
    found = {}
    objects = (directory / "release/deps").glob("notionals-*.notionals.*.rcgu.o")
    for path in sorted(objects):
        data = path.read_bytes()
        rows = sections(data)
        secs = {i: section(data, s) for i, s in enumerate(rows) if s["type"] != 8}
        index = {s["name"]: i for i, s in enumerate(rows)}
        text = subprocess.check_output(["readelf", "-Ws", path], text=True)
        names = {int(line.split()[0][:-1]): line.split() for line in text.splitlines()
                 if line.lstrip()[:1].isdigit()}
        for sym in names.values():
            if sym[3] != "FUNC" or not sym[6].isdigit() or not any(x in sym[-1] for x in (FOLD, *NAMES)):
                continue
            number = int(sym[6])
            code = secs[number]
            require(int(sym[1], 16) == 0 and int(sym[2]) == len(code), "source symbol extent")
            fde, = [off for off, info, a in relocations(secs[index[".rela.eh_frame"]])
                    if names[info >> 32][6] == sym[6] and a == 0 and info & 0xffffffff == 2]
            require(struct.unpack_from("<I", secs[index[".eh_frame"]], fde + 4)[0] == len(code),
                    "source FDE extent")
            operands = []
            for off, info, a in relocations(secs[index[".rela" + rows[number]["name"]]]):
                other = names[info >> 32]
                label = other[-1]
                if other[3] == "SECTION" or other[6].isdigit():
                    label = rows[int(other[6])]["name"]
                if label.startswith(".rodata"):
                    label = secs[int(other[6])][int(other[1], 16):]
                operands.append((off, info & 0xffffffff, a, label))
            instance = (code, operands)
            function = next((f for part, f in NAMES.items() if part in sym[-1]), None)
            if function is None:
                function = LOOKUPS[sum(x[1] == 4 for x in operands)]
            require(found.setdefault(function, instance) == instance,
                    f"{function} instances differ")
    require(set(found) == {w[0] for w in WINDOWS}, "source functions")
    return found


def build(directory):
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", HARNESS + "/Cargo.toml", "--target-dir", directory],
                   cwd=ROOT, check=True, stderr=subprocess.DEVNULL,
                   env={**os.environ, "RUSTFLAGS": FLAGS})
    return functions(Path(directory))


def check(code, target, fields, table, start):
    require(fields == [dict(offset=o, kind=k, width=4, addend=a) for o, k, a, _, _ in table],
            "relocation inventory")
    result = compare(code, target, fields)
    require(result["relocation_qualified"], "instruction mismatch")
    for off, _, _, _, dest in table:
        require(start + off + 4 + struct.unpack_from("<i", target, off)[0] == dest,
                "linked destination")
    return result


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def measure():
    image = (ROOT / NODE).read_bytes()
    require(digest(image) == SHA, "wrong target")
    secs = {s["name"]: s for s in sections(image)}
    fdes = {r["start"]: r for r in eh_frame_records(image)[1]}
    dyn = {addr: value for addr, kind, value in relocations(section(image, secs[".rela.dyn"]))
           if kind == 8}
    require(all(dyn[slot] == value for slot, value in SLOTS.items()), "target slots")
    delta, ro, data = [secs[n]["offset"] - secs[n]["address"]
                       for n in (".text", ".rodata", ".data.rel.ro")]
    for va, expected in LOCATIONS.items():
        length, line, col = struct.unpack_from("<QII", image, va + data + 8)
        name = dyn[va] + ro
        require((image[name:name+length].decode(), line, col) == expected, "target Location")
    for va, value in CONSTANTS.items():
        require(image[va+ro:va+ro+len(value)] == value, "target constant")
    # A zero-sized error without drop glue.
    require(ERROR_VTABLE not in dyn and struct.unpack_from("<QQQ", image, ERROR_VTABLE+data)
            == (0, 0, 1), "target vtable")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require(version.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in version
            and "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        built, again = build(a), build(b)
    bodies, offsets, records = bytearray(), {}, []
    for function, start, end, calls, table in WINDOWS:
        code, operands = built[function]
        require(code == again[function][0] and [x[:3] for x in operands]
                == [x[:3] for x in again[function][1]], "rebuild drift")
        for (_, _, _, symbol), (off, _, _, part, _) in zip(operands, table, strict=True):
            matched = symbol.startswith(part) if type(part) is type(symbol) is bytes else (
                type(part) is type(symbol) and part in symbol)
            require(matched, f"source operand at {off}: {symbol}")
        fields = [dict(offset=o, kind=k, width=4, addend=a) for o, k, a, _ in operands]
        require(fdes[start]["end"] == end, "target FDE")
        for call in calls:
            if image[call+delta] == 0xe8:
                callee = call + 5 + struct.unpack_from("<i", image, call+delta+1)[0]
            else:
                require(image[call+delta:call+delta+2] == b"\xff\x15", "caller")
                callee = dyn[call + 6 + struct.unpack_from("<i", image, call+delta+2)[0]]
            require(callee == start, "caller")
        target = image[start+delta:end+delta]
        result = check(code, target, fields, table, start)
        rejected = []
        controls = [("short source", code[:-1], target, fields),
                    ("instruction", flip(code, 0), target, fields),
                    ("missing relocation", code, target, fields[1:])]
        controls += [(f"operand at {row[0]}", code, flip(target, row[0]), fields) for row in table]
        for label, src, dst, rel in controls:
            try:
                check(src, dst, rel, table, start)
            except ValueError:
                rejected.append(label)
            else:
                raise ValueError(f"accepted {label}")
        if function not in offsets:
            offsets[function] = len(bodies)
            bodies.extend(code)
        records.append(dict(function=function, start=start, end=end, fde=fdes[start],
                            file_offset=start+delta, callers=calls,
                            source_offset=offsets[function],
                            source_body_sha256=digest(code), target_body_sha256=digest(target),
                            relocations=fields, linked_operands=[hex(row[4]) for row in table],
                            rejected=rejected, **result))
    return bodies, dict(work_item=HERE.name, target=NODE, target_sha256=SHA, compiler=version,
                      flags=FLAGS,
                      locations={hex(va): row for va, row in LOCATIONS.items()},
                      sources={p: digest((ROOT / p).read_bytes()) for p in SOURCES},
                      records=records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    code, doc = measure()
    for name, content in [("source.hex", code.hex() + "\n"),
                          ("records.json", json.dumps(doc, indent=2, sort_keys=True) + "\n")]:
        if args.write:
            (HERE / name).write_text(content)
        require((HERE / name).read_text() == content, f"{name} drift")
    print(HERE.name, SHA, "two identical builds")
    for r in doc["records"]:
        print(hex(r["start"]), r["function"], r["bytes"], "bytes,", r["raw_equal_bytes"],
              "raw equal,", r["equal_non_relocation_bytes"], "equal outside relocations,",
              len(r["rejected"]), "controls rejected")
