"""Static RE-007 comparison of the #115 asset price decimals and their collectors."""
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
ERROR = "research/work-items/RE-007-node115-oracle-decimal/harness/error"
SOURCES = [HARNESS + "/" + name for name in (
    "Cargo.toml", "Cargo.lock", "src/main.rs", "src/prices.rs", "src/first.rs",
    "src/second.rs", "books/Cargo.toml", "books/src/lib.rs")]
SOURCES += [ERROR + "/" + name for name in ("Cargo.toml", "src/lib.rs", "src/tags.rs")]
FLAGS = "-C save-temps"

# Linked addresses: .rodata, .data.rel.ro, .text and GOT slots.
CONVERT_LOW, CONVERT_HIGH, ZERO, POWERS = 0x451210, 0x450170, 0x4553c4, 0x91b7c0
UNLISTED, DECIMALS, NEXT_ASSET = 0x64768a8, 0x6478258, 0x64aa638
NO_ROW, NO_BOOK = 0x64a7f38, 0x64b6648
TO_DECIMAL, KIND_DROP, OTHER_DROP, RESUME = 0x5c43c60, 0x42320d0, 0x53db290, 0x63f0a50
UNWRAP, BOUNDS, SUBTRACT = 0x64df830, 0x64df620, 0x64df848
MULTIPLY, ADD, BOOK_PRICE = 0x64df870, 0x64df520, 0x64e4e78
MALLOC, FREE, ALLOC_ERROR = 0x64df480, 0x64df4a0, 0x64df498
SLOTS = {BOOK_PRICE: 0x38d26a0, MALLOC: 0x6355830, FREE: 0x635de30, ALLOC_ERROR: 0x141e264}
ROW = ("l1/src/clearinghouse/oracle/oracle.rs", 438, 18)
BOOK = ("l1/src/books.rs", 14, 16)
LOCATIONS = {UNLISTED: ("l1/src/perp_meta.rs", 163, 38),
             DECIMALS: ("l1/src/perp_meta.rs", 287, 28),
             NEXT_ASSET: ("l1/src/asset/pdi.rs", 32, 14),
             NO_ROW: ROW, 0x642d3f8: ROW, NO_BOOK: BOOK, 0x6437528: BOOK}

DROP, DATA = "drop_in_place$LT$error..Error$GT$", None
# Relocation offset, kind, addend, source symbol part and destination.
PRICES = [(165, 2, -4, ".LCPI", CONVERT_LOW), (175, 2, -4, ".LCPI", CONVERT_HIGH),
          (197, 2, -4, "6prices5POW10", POWERS),
          (362, 4, -4, "16base2_to_decimal", TO_DECIMAL), (393, 4, -4, DROP, OTHER_DROP),
          (421, 2, 0, "anon.", ZERO), (432, 2, 8, "anon.", ZERO + 8),
          (479, 4, -4, DROP, KIND_DROP), (586, 9, -4, "4Book5price", BOOK_PRICE),
          (679, 2, -4, ".LCPI", CONVERT_LOW), (687, 2, -4, ".LCPI", CONVERT_HIGH),
          (709, 2, -4, "6prices5POW10", POWERS),
          (866, 4, -4, "16base2_to_decimal", TO_DECIMAL), (903, 4, -4, DROP, OTHER_DROP),
          (925, 2, 0, "anon.", ZERO), (936, 2, 8, "anon.", ZERO + 8),
          (987, 4, -4, DROP, KIND_DROP),
          (1086, 2, -4, DATA, UNLISTED), (1092, 9, -4, "6option13unwrap_failed", UNWRAP),
          (1099, 2, -4, DATA, DECIMALS),
          (1105, 9, -4, "24panic_const_sub_overflow", SUBTRACT),
          (1112, 2, -4, DATA, NO_ROW), (1118, 9, -4, "18panic_bounds_check", BOUNDS),
          (1125, 2, -4, DATA, NO_BOOK), (1131, 9, -4, "18panic_bounds_check", BOUNDS)]
COLLECT = [(64, 9, -4, "7raw_vec12handle_error", ALLOC_ERROR), (86, 9, -4, "_rjem_malloc", MALLOC),
           (232, 4, -4, "4View6prices", 0x5361cb0),
           (354, 2, -4, DATA, NEXT_ASSET),
           (360, 9, -4, "24panic_const_mul_overflow", MULTIPLY),
           (369, 2, -4, DATA, NEXT_ASSET), (375, 9, -4, "24panic_const_add_overflow", ADD),
           (394, 9, -4, "7raw_vec12handle_error", ALLOC_ERROR),
           (424, 9, -4, "_rjem_sdallocx", FREE), (432, 4, -4, "_Unwind_Resume", RESUME)]
# The first copy has its own power table, error drop and bounds Locations.
MOVED = {POWERS: 0x5ed748, OTHER_DROP: 0x2308120, NO_ROW: 0x642d3f8, NO_BOOK: 0x6437528}
FIRST = [(*row[:4], MOVED.get(row[4], row[4])) for row in PRICES]

# Function, start, end, direct call sites, operand table.
WINDOWS = [("View::prices", 0x22e4810, 0x22e4c7f, [0x234b857], FIRST),
           ("View::prices", 0x5361cb0, 0x536211f, [0x5b94027, 0x5b9aac7], PRICES),
           ("Vec::from_iter", 0x5b93f40, 0x5b940f4, [0x54be12d], COLLECT),
           ("Vec::from_iter", 0x5b9a9e0, 0x5b9ab94, [0x54b1aef], COLLECT)]
NAMES = {"View::prices": "4View6prices17h", "Vec::from_iter": "$GT$9from_iter17h"}
# Constants whose bytes the source also supplies, by operand offset.
CONTENTS = {"View::prices": {165: 16, 175: 16, 197: 2048, 679: 16, 687: 16, 709: 2048},
            "Vec::from_iter": {}}


def section(data, s):
    return data[s["offset"]:s["offset"] + s["size"]]


def relocations(data):
    return struct.iter_unpack("<QQq", data)


def functions(directory):
    """Body, operands and referenced constants of each function after ThinLTO."""
    found = {}
    objects = (directory / "release/deps").glob("asset_decimals-*.asset_decimals.*.rcgu.o")
    for path in sorted(objects):
        data = path.read_bytes()
        rows = sections(data)
        secs = {i: section(data, s) for i, s in enumerate(rows) if s["type"] != 8}
        index = {s["name"]: i for i, s in enumerate(rows)}
        text = subprocess.check_output(["readelf", "-Ws", path], text=True)
        names = {int(line.split()[0][:-1]): line.split() for line in text.splitlines()
                 if line.lstrip()[:1].isdigit()}
        for sym in names.values():
            function = next((f for f, part in NAMES.items() if part in sym[-1]), None)
            if sym[3] != "FUNC" or not sym[6].isdigit() or function is None:
                continue
            number = int(sym[6])
            code = secs[number]
            require(int(sym[1], 16) == 0 and int(sym[2]) == len(code), "source symbol extent")
            fde, = [off for off, info, a in relocations(secs[index[".rela.eh_frame"]])
                    if names[info >> 32][6] == sym[6] and a == 0 and info & 0xffffffff == 2]
            require(struct.unpack_from("<I", secs[index[".eh_frame"]], fde + 4)[0] == len(code),
                    "source FDE extent")
            operands, contents = [], {}
            for off, info, a in relocations(secs[index[".rela" + rows[number]["name"]]]):
                other = names[info >> 32]
                label = other[-1]
                if other[3] == "SECTION":
                    label = rows[int(other[6])]["name"]
                if off in CONTENTS[function]:
                    at = int(other[1], 16)
                    contents[off] = secs[int(other[6])][at:at + CONTENTS[function][off]]
                operands.append((off, info & 0xffffffff, a, label))
            instance = (code, operands, contents)
            require(found.setdefault(function, instance) == instance,
                    f"{function} instances differ")
    require(found.keys() == NAMES.keys(), "source functions")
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
    require(image[ZERO+ro:ZERO+ro+12] == bytes(12), "zero decimal")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require(version.startswith("rustc 1.95.0 ") and "LLVM version: 22.1.2" in version
            and "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        built, again = build(a), build(b)
    bodies, offsets, records = bytearray(), {}, []
    for function, start, end, calls, table in WINDOWS:
        code, operands, contents = built[function]
        require(code == again[function][0] and [x[:3] for x in operands]
                == [x[:3] for x in again[function][1]], "rebuild drift")
        for (_, _, _, symbol), (off, _, _, part, _) in zip(operands, table, strict=True):
            require(part is None or part in symbol, f"source operand at {off}: {symbol}")
        require(contents.keys() == CONTENTS[function].keys(), "source constants")
        fields = [dict(offset=o, kind=k, width=4, addend=a) for o, k, a, _ in operands]
        require(fdes[start]["end"] == end, "target FDE")
        for call in calls:
            require(image[call+delta] == 0xe8 and call + 5
                    + struct.unpack_from("<i", image, call+delta+1)[0] == start, "caller")
        target = image[start+delta:end+delta]
        result = check(code, target, fields, table, start)
        for off, _, _, _, dest in table:
            content = contents.get(off, b"")
            require(image[dest+ro:dest+ro+len(content)] == content, f"constant at {off}")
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
                            equal_constant_bytes=sum({row[4]: len(contents.get(row[0], b""))
                                                          for row in table}.values()),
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
