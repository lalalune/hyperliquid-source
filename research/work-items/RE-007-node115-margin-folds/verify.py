"""Static RE-007 comparison of three #115 functions that sum margin over positions."""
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
    "Cargo.toml", "Cargo.lock", "book/Cargo.toml", "book/src/lib.rs", "margin/Cargo.toml",
    "margin/src/available.rs", "margin/src/deficits.rs", "margin/src/lib.rs",
    "margin/src/oracle.rs", "margin/src/qty.rs", "margin/src/state.rs", "margin/src/totals.rs",
    "rows/Cargo.toml", "rows/src/lib.rs", "src/main.rs")]
FLAGS = "-C save-temps"

# Linked addresses: .text, .data.rel.ro, .rodata and GOT slots.
NEXT, NEXT_END, SEARCH, RESUME = 0x37c5ba0, 0x37c5dc4, 0x455cb20, 0x63f0a50
TOTALS, AVAILABLE, SUMMARY, EVENT = 0x64e6d20, 0x64e8bb0, 0x64e95d8, 0x64e4ea8
GROW, FREE, ERR, BOUNDS, PANIC = 0x64e95d0, 0x64df4a0, 0x64df6a0, 0x64df620, 0x64df730
SLOTS = {TOTALS: 0x3beb980, AVAILABLE: 0x3beb700, SUMMARY: 0x448b800, EVENT: 0x4524e40,
         GROW: 0x43bc3d0, FREE: 0x635de30, ERR: 0x1680c30, BOUNDS: 0x1680cbf, PANIC: 0x1680e60}
SIGNED, AMOUNT, MINUS = 0x64765b8, 0x64765d0, 0x64765a0
QUANTITY, KIND, ROW, ERROR_VTABLE = 0x6476588, 0x6476570, 0x6476558, 0x6478138
LOCATIONS = {SIGNED: ("l1/src/qtys/mod.rs", 834, 1), AMOUNT: ("l1/src/qtys/mod.rs", 833, 1),
             MINUS: ("l1/src/qtys/impl_ntl.rs", 70, 1), QUANTITY: ("l1/src/qtys/mod.rs", 847, 1),
             KIND: ("l1/src/clearinghouse/user_state.rs", 89, 60),
             ROW: ("l1/src/clearinghouse/oracle/oracle.rs", 433, 18)}
ERROR_HEAD = struct.pack("<QQQ", 0, 0, 1)
# Read-only operands: the value is compared in the source and the target.
MESSAGE, UNREACHABLE = 0x7bc44d, 0x7bad6b
CONSTANTS = {MESSAGE: b"called `Result::unwrap()` on an `Err` value",
             UNREACHABLE: b"internal error: entered unreachable code"}
STEP = "btree..map..Iter$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..iterator..Iterator$GT$4next17h"


def operand(offset, symbol, dest):
    """A call through a slot for a symbol, else the address of read-only data."""
    return (offset, 9 if type(symbol) is str else 2, -4, symbol, dest)


def place(offset, dest):
    return operand(offset, bytes(8), dest)


def unwrap(offset):
    return [operand(offset, CONSTANTS[MESSAGE], MESSAGE),
            operand(offset + 7, ERROR_HEAD, ERROR_VTABLE), place(offset + 14, QUANTITY),
            operand(offset + 30, "6result13unwrap_failed", ERR)]


def event(offset, gap, dest):
    return [place(offset, dest), operand(offset + gap, "4book5event17h", EVENT)]


# Relocation offset, kind, addend, source symbol or bytes and destination.
SUMS = [(0x186, 4, -4, STEP, NEXT), operand(0x231, "4book7summary17h", SUMMARY),
        *event(0x2e4, 6, SIGNED), *event(0x2fb, 6, AMOUNT), *event(0x327, 6, AMOUNT),
        *event(0x375, 6, SIGNED), place(0x3d3, ROW), operand(0x3de, "18panic_bounds_check", BOUNDS)]
ONE = [operand(0xd1, "GT$6totals17h", TOTALS), *event(0x10d, 12, MINUS),
       (0x133, 4, -4, "16binary_search_by17h", SEARCH), operand(0x203, "4book7summary17h", SUMMARY),
       *unwrap(0x227), operand(0x24c, CONSTANTS[UNREACHABLE], UNREACHABLE), place(0x253, KIND),
       operand(0x25e, "9panicking5panic", PANIC), place(0x265, ROW),
       operand(0x26e, "18panic_bounds_check", BOUNDS)]
LIST = [operand(0x5c, "GT$6totals17h", TOTALS), *event(0xbe, 8, MINUS),
        operand(0x101, "8grow_one17h", GROW), (0x286, 4, -4, STEP, NEXT),
        operand(0x2be, "GT$9available17h", AVAILABLE), operand(0x2e5, "8grow_one17h", GROW),
        *unwrap(0x320), operand(0x364, "_rjem_sdallocx", FREE),
        (0x36c, 4, -4, "_Unwind_Resume", RESUME)]
WINDOWS = [
    ("deficits", 0x3beb390, 0x3beb700, [0x3914520, 0x442dbc0, 0x4473dc4], LIST),
    ("available", 0x3beb700, 0x3beb972,
     [0x2f06639, 0x3beb64c, 0x4202a89, 0x446c761, 0x446e14d, 0x446f1f6, 0x4472782, 0x44727df,
      0x4474504, 0x447cbfb, 0x447cc30, 0x447e2b1], ONE),
    ("totals", 0x3beb980, 0x3bebd62,
     [0x296b18f, 0x2a85bae, 0x2bf6617, 0x2bf69a7, 0x2c32a12, 0x2c61bef, 0x2c690f0, 0x2c76f1e,
      0x38e3184, 0x3beb3ea, 0x3beb7cf, 0x446bac2], SUMS)]
NAMES = {"GT$8deficits17h": "deficits", "GT$9available17h": "available",
         "GT$6totals17h": "totals", STEP: "next"}


def section(data, s):
    return data[s["offset"]:s["offset"] + s["size"]]


def relocations(data):
    return struct.iter_unpack("<QQq", data)


def functions(directory):
    """Body and operands of each function after ThinLTO."""
    found = {}
    objects = (directory / "release/deps").glob("folds-*.rcgu.o.rcgu.o")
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
    require(set(found) == set(NAMES.values()), "source functions")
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
    # The tree step stays out of line at the target's size, so it is not claimed but checked.
    code, operands = built["next"]
    require(fdes[NEXT]["end"] == NEXT_END and compare(
        code, image[NEXT+delta:NEXT_END+delta],
        [dict(offset=o, kind=k, width=4, addend=a) for o, k, a, _ in operands]
    )["relocation_qualified"], "tree step")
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
                          ("records.json", json.dumps(doc, indent=2) + "\n")]:
        if args.write:
            (HERE / name).write_text(content, encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == content, f"{name} drift")
    print(HERE.name, SHA, "two identical builds")
    for r in doc["records"]:
        print(hex(r["start"]), r["function"], r["bytes"], "bytes,", r["raw_equal_bytes"],
              "raw equal,", r["equal_non_relocation_bytes"], "equal outside relocations,",
              len(r["rejected"]), "controls rejected")
