"""Static RE-007 comparison of the #115 functions that rest and release a perp order."""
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
    "Cargo.toml", "Cargo.lock", "limits/Cargo.toml", "limits/src/lib.rs", "src/account.rs",
    "src/main.rs", "src/map.rs", "src/meta.rs", "src/rest.rs")]
FLAGS = "-C save-temps"

# Linked addresses: .text, .data.rel.ro, .data and GOT slots.
ACCOUNT, TREE, DEQUE = 0x4716be0, 0x35be560, 0x455cb20
LEVERAGE, APPLY = 0x420adb0, 0x4483bb0
NO_ACCOUNT, INITIAL = 0x64fda80, 0x44e9f40
MARK, ONCE, ONCE_VTABLE = 0x648ba20, 0x648c4c0, 0x648c498
LIMITS, CALL_ONCE, BOUNDS = 0x64e5b20, 0x64df9f0, 0x64df620
SLOTS = {0x64e5ad8: 0x44875a0, 0x64e5a48: 0x4487db0,
         LIMITS: 0x447fe90, CALL_ONCE: 0x5c87d50, BOUNDS: 0x1680cbf,
         ONCE_VTABLE + 24: 0x44dd1b0, ONCE_VTABLE + 32: 0x44db370, NO_ACCOUNT: INITIAL}
LOCATIONS = {MARK: ("l1/src/clearinghouse/oracle/oracle.rs", 433, 18),
             ONCE: ("/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs",
                    219, 20)}
# The unset default account: an initializer, 112 unused bytes and the state word.
LAZY = bytes(120) + struct.pack("<Q", 3)
ONCE_HEAD = struct.pack("<QQQ", 0, 8, 8) + bytes(16)
STATIC = ".data._ZN7resting4rest10NO_ACCOUNT"
# Relocation offset, kind, addend, source symbol or section and destination.
REST = [(0x85, 9, -4, "6limits5inner17h", LIMITS),
        (0x118, 4, -4, "4rest5Users3get17h", ACCOUNT),
        (0x121, 2, 116, STATIC, NO_ACCOUNT + 120),
        (0x133, 2, -4, STATIC, NO_ACCOUNT),
        (0x169, 4, -4, "11search_tree17h", TREE),
        (0x1c8, 4, -4, "6search17h", DEQUE),
        (0x21a, 4, -4, "4meta16default_leverage17h", LEVERAGE),
        (0x295, 4, -4, "4rest5Index5apply17h", APPLY),
        (0x317, 2, -4, STATIC, NO_ACCOUNT),
        (0x32d, 2, 116, STATIC, NO_ACCOUNT + 120),
        (0x334, 2, -4, ONCE_HEAD, ONCE_VTABLE),
        (0x33b, 2, -4, bytes(8) + struct.pack("<QII", 76, 219, 20), ONCE),
        (0x34b, 9, -4, "4Once4call", CALL_ONCE),
        (0x357, 2, -4, bytes(8), MARK),
        (0x35d, 9, -4, "18panic_bounds_check", BOUNDS)]
RELEASE = [(0x3c, 4, -4, "4rest5Users3get17h", ACCOUNT),
           (0x45, 2, 116, STATIC, NO_ACCOUNT + 120),
           (0x57, 2, -4, STATIC, NO_ACCOUNT),
           (0x84, 4, -4, "11search_tree17h", TREE),
           (0xa6, 4, -4, "6search17h", DEQUE),
           (0xe9, 4, -4, "4meta16default_leverage17h", LEVERAGE),
           (0x18d, 4, -4, "4rest5Index5apply17h", APPLY),
           (0x1a3, 2, -4, STATIC, NO_ACCOUNT),
           (0x1b6, 2, 116, STATIC, NO_ACCOUNT + 120),
           (0x1bd, 2, -4, ONCE_HEAD, ONCE_VTABLE),
           (0x1c4, 2, -4, bytes(8) + struct.pack("<QII", 76, 219, 20), ONCE),
           (0x1d4, 9, -4, "4Once4call", CALL_ONCE),
           (0x1e0, 2, -4, bytes(8), MARK),
           (0x1e6, 9, -4, "18panic_bounds_check", BOUNDS)]
WINDOWS = [("rest", 0x44875a0, 0x4487901, [0x23ee00b, 0x5903d7b, 0x590badb], REST),
           ("release", 0x4487db0, 0x4487f9a, [0x23d029c], RELEASE)]
NAMES = {"4rest4rest17h": "rest", "4rest7release17h": "release"}


def section(data, s):
    return data[s["offset"]:s["offset"] + s["size"]]


def relocations(data):
    return struct.iter_unpack("<QQq", data)


def functions(directory):
    """Body and operands of each function after ThinLTO."""
    found = {}
    objects = (directory / "release/deps").glob("resting-*.resting.*.rcgu.o")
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
                if label.startswith(STATIC):
                    require(secs[int(other[6])] == LAZY, "source static")
                elif label.startswith(".data.rel.ro"):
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
    delta, ro, data, writable = [secs[n]["offset"] - secs[n]["address"]
                                 for n in (".text", ".rodata", ".data.rel.ro", ".data")]
    for va, expected in LOCATIONS.items():
        length, line, col = struct.unpack_from("<QII", image, va + data + 8)
        name = dyn[va] + ro
        require((image[name:name+length].decode(), line, col) == expected, "target Location")
    static = image[NO_ACCOUNT+writable:NO_ACCOUNT+writable+128]
    require(static[8:] == LAZY[8:], "target static")
    require(image[ONCE_VTABLE+data:ONCE_VTABLE+data+24] == ONCE_HEAD[:24], "target vtable")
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
