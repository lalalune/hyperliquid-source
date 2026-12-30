"""Static RE-007 comparison of five #115 questions about a user's position."""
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
    "Cargo.toml", "Cargo.lock", "src/account.rs", "src/main.rs", "src/map.rs", "src/meta.rs",
    "src/state.rs", "src/users.rs")]
FLAGS = "-C save-temps"

# Linked addresses: .text, .data.rel.ro, .data, .rodata and GOT slots.
ACCOUNT, TREE, DEQUE = 0x4716be0, 0x35be560, 0x455cb20
NO_ACCOUNT, INITIAL = 0x64fda80, 0x44e9f40
ONCE, ONCE_VTABLE = 0x648c4c0, 0x648c498
QUANTITY, ASSET, ERROR_VTABLE, MESSAGE = 0x648b9f0, 0x64768a8, 0x648c598, 0x7d3212
CALL_ONCE, NONE, ERR = 0x64df9f0, 0x64df830, 0x64df6a0
SLOTS = {CALL_ONCE: 0x5c87d50, NONE: 0x1680c10, ERR: 0x1680c30,
         ONCE_VTABLE + 24: 0x44dd1b0, ONCE_VTABLE + 32: 0x44db370, NO_ACCOUNT: INITIAL,
         0x64e4f90: 0x446bcd0, 0x64e4e80: 0x44895f0, 0x64e5b48: 0x448a370,
         0x64e5a98: 0x44881b0, 0x64e5a90: 0x4488820}
LOCATIONS = {QUANTITY: ("l1/src/qtys/mod.rs", 848, 1), ASSET: ("l1/src/perp_meta.rs", 163, 38),
             ONCE: ("/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs",
                    219, 20)}
# The unset default account: an initializer, 112 unused bytes and the state word.
LAZY = bytes(120) + struct.pack("<Q", 3)
ONCE_HEAD = struct.pack("<QQQ", 0, 8, 8) + bytes(16)
ERROR_HEAD = struct.pack("<QQQ", 0, 0, 1)
UNWRAP = b"called `Result::unwrap()` on an `Err` value"
STATIC = "9positions5users10NO_ACCOUNT17h"


def table(start, tree, deque, extra, lazy):
    """Relocation offset, kind, addend, source symbol or bytes and destination."""
    return [(start, 4, -4, "5users5Users3get17h", ACCOUNT),
            (start + lazy[0], 2, 116, STATIC, NO_ACCOUNT + 120),
            (start + lazy[0] + 18, 2, -4, STATIC, NO_ACCOUNT),
            (tree, 4, -4, "11search_tree17h", TREE),
            (deque, 4, -4, "6search17h", DEQUE), *extra,
            (lazy[1], 2, -4, STATIC, NO_ACCOUNT),
            (lazy[2], 2, 116, STATIC, NO_ACCOUNT + 120),
            (lazy[2] + 7, 2, -4, ONCE_HEAD, ONCE_VTABLE),
            (lazy[2] + 14, 2, -4, bytes(8) + struct.pack("<QII", 76, 219, 20), ONCE),
            (lazy[3], 9, -4, "4Once4call", CALL_ONCE)]


SIZE = table(0xf, 0x54, 0x76, [], (6, 0xbd, 0xd0, 0xf1))
# Function, start, end, calls through its slot, operand table.
WINDOWS = [
    ("size", 0x446bcd0, 0x446bdcd, [0x22f6128, 0x22f6225, 0x50ea8c8, 0x50ea9c5], SIZE),
    ("size", 0x44895f0, 0x44896ed, [0x22e54b3, 0x22eff31, 0x23470f6, 0x447bc16, 0x5b8a666], SIZE),
    ("word_30", 0x448a370, 0x448a475, [0x2419fc8, 0x593af11, 0x593ba61],
     table(0x12, 0x57, 0x79, [], (6, 0xc5, 0xd8, 0xf9))),
    ("is_exactly", 0x44881b0, 0x44882ff,
     [0x23ec8cf, 0x2d3a75d, 0x59028a4, 0x590a604, 0x5a21afe, 0x5a224be],
     table(0x18, 0x64, 0x88,
           [(0xc2, 2, -4, UNWRAP, MESSAGE), (0xc9, 2, -4, ERROR_HEAD, ERROR_VTABLE),
            (0xd0, 2, -4, bytes(8), QUANTITY), (0xe0, 9, -4, "6result13unwrap_failed", ERR)],
           (6, 0x10c, 0x122, 0x143))),
    ("check_cross", 0x4488820, 0x44889e4,
     [0x23ec2da, 0x275393a, 0x590228b, 0x5909feb, 0x5aed36a, 0x5aed59a],
     table(0x45, 0x8e, 0xbe,
           [(0x17a, 2, -4, bytes(8), ASSET), (0x180, 9, -4, "6option13unwrap_failed", NONE)],
           (9, 0x187, 0x19d, 0x1bb)))]
NAMES = {"5State4size17h": "size", "5State7word_3017h": "word_30",
         "5State10is_exactly17h": "is_exactly", "5State11check_cross17h": "check_cross"}


def section(data, s):
    return data[s["offset"]:s["offset"] + s["size"]]


def relocations(data):
    return struct.iter_unpack("<QQq", data)


def functions(directory):
    """Body and operands of each function after ThinLTO."""
    found, statics = {}, []
    objects = (directory / "release/deps").glob("positions-*.positions.*.rcgu.o")
    for path in sorted(objects):
        data = path.read_bytes()
        rows = sections(data)
        secs = {i: section(data, s) for i, s in enumerate(rows) if s["type"] != 8}
        index = {s["name"]: i for i, s in enumerate(rows)}
        statics += [secs[i] for name, i in index.items()
                    if name.startswith(".data.") and STATIC in name]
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
    require(statics == [LAZY], "source static")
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
    delta, ro, data, writable = [secs[n]["offset"] - secs[n]["address"]
                                 for n in (".text", ".rodata", ".data.rel.ro", ".data")]
    for va, expected in LOCATIONS.items():
        length, line, col = struct.unpack_from("<QII", image, va + data + 8)
        name = dyn[va] + ro
        require((image[name:name+length].decode(), line, col) == expected, "target Location")
    static = image[NO_ACCOUNT+writable:NO_ACCOUNT+writable+128]
    require(static[8:] == LAZY[8:], "target static")
    require(image[ONCE_VTABLE+data:ONCE_VTABLE+data+24] == ONCE_HEAD[:24], "target vtable")
    require(ERROR_VTABLE not in dyn and image[ERROR_VTABLE+data:ERROR_VTABLE+data+24]
            == ERROR_HEAD, "target error vtable")
    require(image[MESSAGE+ro:MESSAGE+ro+len(UNWRAP)] == UNWRAP, "target message")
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
                          ("records.json", json.dumps(doc, indent=2) + "\n")]:
        if args.write:
            (HERE / name).write_text(content, encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == content, f"{name} drift")
    print(HERE.name, SHA, "two identical builds")
    for r in doc["records"]:
        print(hex(r["start"]), r["function"], r["bytes"], "bytes,", r["raw_equal_bytes"],
              "raw equal,", r["equal_non_relocation_bytes"], "equal outside relocations,",
              len(r["rejected"]), "controls rejected")
