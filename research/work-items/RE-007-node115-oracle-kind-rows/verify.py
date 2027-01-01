"""Static RE-007 comparison of the #115 oracle kind rows."""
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
    "Cargo.toml", "Cargo.lock", "src/main.rs", "src/kinds.rs")]
FLAGS = "-C save-temps"

# Linked addresses: .data.rel.ro, .text and GOT slots. The target has two
# copies of one Location, like the source.
DERIVE, DERIVE_COPY = 0x647a6b0, 0x6479ac8
GROW, RESUME = 0x43bd910, 0x63f0a50
ADD, SUBTRACT = 0x64df520, 0x64df848
MALLOC, FREE, ALLOC_ERROR = 0x64df480, 0x64df4a0, 0x64df498
SLOTS = {MALLOC: 0x6355830, FREE: 0x635de30, ALLOC_ERROR: 0x141e264}
LINE = ("l1/src/clearinghouse/oracle/oracle_kind.rs", 3, 105)
LOCATIONS = {DERIVE: LINE, DERIVE_COPY: LINE}

HERE_LOCATION, OTHER_LOCATION = ".data.rel.ro", "anon."
# Relocation offset, kind, addend, source symbol part and destination.
ROWS = [(171, 9, -4, "_rjem_malloc", MALLOC), (311, 4, -4, "do_reserve_and_handle", GROW),
        (506, 2, -4, HERE_LOCATION, DERIVE),
        (512, 9, -4, "24panic_const_sub_overflow", SUBTRACT),
        (561, 2, -4, OTHER_LOCATION, DERIVE_COPY),
        (567, 9, -4, "24panic_const_add_overflow", ADD),
        (576, 2, -4, HERE_LOCATION, DERIVE), (582, 9, -4, "24panic_const_add_overflow", ADD),
        (591, 2, -4, OTHER_LOCATION, DERIVE_COPY),
        (597, 9, -4, "24panic_const_add_overflow", ADD),
        (604, 2, -4, HERE_LOCATION, DERIVE), (610, 9, -4, "24panic_const_add_overflow", ADD),
        (617, 2, -4, HERE_LOCATION, DERIVE),
        (623, 9, -4, "24panic_const_sub_overflow", SUBTRACT),
        (639, 9, -4, "7raw_vec12handle_error", ALLOC_ERROR),
        (673, 9, -4, "_rjem_sdallocx", FREE), (681, 4, -4, "_Unwind_Resume", RESUME)]

# Function, start, end, direct call sites, operand table.
WINDOWS = [("Vec::from_iter", 0x3db4e40, 0x3db50ed, [0x3bcb6e3], ROWS)]
NAMES = {"Vec::from_iter": "$GT$9from_iter17h"}


def section(data, s):
    return data[s["offset"]:s["offset"] + s["size"]]


def relocations(data):
    return struct.iter_unpack("<QQq", data)


def functions(directory):
    """Body and operands of each function after ThinLTO."""
    found = {}
    objects = (directory / "release/deps").glob("oracle_kinds-*.oracle_kinds.*.rcgu.o")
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
            operands = []
            for off, info, a in relocations(secs[index[".rela" + rows[number]["name"]]]):
                other = names[info >> 32]
                label = other[-1]
                if other[3] == "SECTION":
                    label = rows[int(other[6])]["name"]
                operands.append((off, info & 0xffffffff, a, label))
            instance = (code, operands)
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
            require(part is None or part in symbol, f"source operand at {off}: {symbol}")
        fields = [dict(offset=o, kind=k, width=4, addend=a) for o, k, a, _ in operands]
        require(fdes[start]["end"] == end, "target FDE")
        for call in calls:
            require(image[call+delta] == 0xe8 and call + 5
                    + struct.unpack_from("<i", image, call+delta+1)[0] == start, "caller")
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
