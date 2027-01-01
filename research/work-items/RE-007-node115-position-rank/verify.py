"""Static RE-007 comparison of the #115 function that ranks a position."""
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
    "Cargo.toml", "Cargo.lock", "risk/Cargo.toml", "risk/src/lib.rs", "src/account.rs",
    "src/main.rs", "src/map.rs", "src/meta.rs", "src/rank.rs")]
FLAGS = "-C save-temps"

# Linked addresses: .text, .data.rel.ro, .rodata and GOT slots.
TREE, DEQUE = 0x35be560, 0x455cb20
EVENT, TIERS, MARGIN, SUMMARY = 0x64e4ea8, 0x64e6dc0, 0x64e8ba8, 0x64e6d20
ERR, NONE, BOUNDS = 0x64df6a0, 0x64df830, 0x64df620
SLOTS = {EVENT: 0x4524e40, TIERS: 0x3c43150, MARGIN: 0x38b54b0, SUMMARY: 0x3beb980,
         ERR: 0x1680c30, NONE: 0x1680c10, BOUNDS: 0x1680cbf}
SATURATED, PRODUCT, ENTRY, ROW = 0x648ba50, 0x648be00, 0x648ba38, 0x648ba20
LOCATIONS = {SATURATED: ("l1/src/qtys/impl_ntl.rs", 70, 1),
             PRODUCT: ("l1/src/clearinghouse/position.rs", 204, 57),
             ENTRY: ("l1/src/qtys/mod.rs", 847, 1),
             ROW: ("l1/src/clearinghouse/oracle/oracle.rs", 433, 18)}
ERROR_VTABLE, FLOOR = 0x648c598, 0x459b00
ERROR_HEAD = struct.pack("<QQQ", 0, 0, 1)
# Read-only operands: the value is compared in the source and the target.
CONSTANTS = {FLOOR: struct.pack("<d", 1e-8),
             0x7d3212: b"called `Result::unwrap()` on an `Err` value",
             0x451210: struct.pack("<4I", 0x43300000, 0x45300000, 0, 0),
             0x450170: struct.pack("<2d", 2.0**52, 2.0**84)}


def constant(offset, va):
    return (offset, 2, -4, CONSTANTS[va], va)


# Relocation offset, kind, addend, source symbol or bytes and destination.
RANK = [(0x65, 4, -4, "11search_tree17h", TREE), (0x8d, 4, -4, "6search17h", DEQUE),
        (0x149, 4, -4, "11search_tree17h", TREE), (0x178, 4, -4, "6search17h", DEQUE),
        (0x1f4, 9, -4, "4risk5tiers17h", TIERS), (0x200, 9, -4, "5Tiers11maintenance17h", MARGIN),
        (0x233, 9, -4, "4risk5event17h", EVENT), (0x23a, 2, -4, bytes(8), SATURATED),
        (0x284, 9, -4, "4risk7summary17h", SUMMARY),
        constant(0x2a7, 0x451210), constant(0x2af, 0x450170), constant(0x2cc, FLOOR),
        constant(0x31b, FLOOR), constant(0x328, FLOOR), constant(0x339, 0x7d3212),
        (0x340, 2, -4, ERROR_HEAD, ERROR_VTABLE), (0x347, 2, -4, bytes(8), ENTRY),
        (0x357, 9, -4, "6result13unwrap_failed", ERR), (0x35e, 2, -4, bytes(8), PRODUCT),
        (0x364, 9, -4, "6option13unwrap_failed", NONE), (0x381, 2, -4, bytes(8), SATURATED),
        (0x393, 9, -4, "4risk5event17h", EVENT), constant(0x3ad, FLOOR),
        (0x3e6, 2, -4, bytes(8), ROW), (0x3ec, 9, -4, "18panic_bounds_check", BOUNDS)]
WINDOWS = [("rank", 0x446b840, 0x446bc30, [0x3913f74, 0x3914ebf], RANK)]
NAMES = {"7ranking4rank4rank17h": "rank"}


def section(data, s):
    return data[s["offset"]:s["offset"] + s["size"]]


def relocations(data):
    return struct.iter_unpack("<QQq", data)


def functions(directory):
    """Body and operands of each function after ThinLTO."""
    found = {}
    objects = (directory / "release/deps").glob("ranking-*.ranking.*.rcgu.o")
    for path in sorted(objects):
        data = path.read_bytes()
        rows = sections(data)
        secs = {i: section(data, s) for i, s in enumerate(rows) if s["type"] != 8}
        index = {s["name"]: i for i, s in enumerate(rows)}
        text = subprocess.check_output(["readelf", "-Ws", path], text=True)
        names = {int(line.split()[0][:-1]): line.split() for line in text.splitlines()
                 if line.lstrip()[:1].isdigit()}
        for sym in names.values():
            if sym[3] != "FUNC" or not sym[6].isdigit() or not any(x in sym[-1] for x in NAMES):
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
                if label.startswith((".data.rel.ro", ".rodata")):
                    label = secs[int(other[6])][int(other[1], 16):]
                operands.append((off, info & 0xffffffff, a, label))
            instance = (code, operands)
            function, = [f for part, f in NAMES.items() if part in sym[-1]]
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
    require(ERROR_VTABLE not in dyn and image[ERROR_VTABLE+data:ERROR_VTABLE+data+24]
            == ERROR_HEAD, "target error vtable")
    for va, value in CONSTANTS.items():
        require(image[va+ro:va+ro+len(value)] == value, "target constant")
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
            matched = type(part) is type(symbol) and (
                symbol.startswith(part) if type(part) is bytes else part in symbol)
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
