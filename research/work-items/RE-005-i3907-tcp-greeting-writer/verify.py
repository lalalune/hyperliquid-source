#!/usr/bin/env python3
"""Rebuild the #115 TCP greeting writer. Only the new Rust check is executed."""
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
import unwind_compare_115 as unwind  # noqa: E402
from byte_progress import digest, require  # noqa: E402

WRITER = 0x2CD8270
RESERVE = 0x231E050
FINISH = 0x231DC90
ERROR_SLOT = 0x64DF498
ERROR = "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error"
FLAGS = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1"]


def build(out):
    """Use the existing locked component, including its vendored dependencies."""
    vectors = HERE.parent / "RE-001-i11360-w14n7-greeting-growth/vectors.txt"
    require(digest(vectors.read_bytes()) ==
            "da847ad4eb3176b2022c9c25e966ba821c6956838757f0b22c5dc8b2dd067935",
            "growth vector identity")
    subprocess.run(
        ["cargo", "+1.95.0", "build", "--quiet", "--release", "--locked", "--offline",
         "--manifest-path", "src/net-utils/Cargo.toml", "--target-dir", out],
        cwd=ROOT, check=True, env=dict(os.environ, CARGO_PROFILE_RELEASE_PANIC="unwind"),
    )
    release = out / "release"
    codec, = (release / "deps").glob("libbincode_fork-*.rlib")
    rustc = ["rustc", "+1.95.0", *FLAGS, "-L", f"dependency={release / 'deps'}",
             "--extern", f"net_utils={release / 'libnet_utils.rlib'}",
             "--extern", f"bincode_fork={codec}"]
    subprocess.run([*rustc, "--crate-type=rlib", "--crate-name=tcp_greeting",
                    "--emit=obj,link", "--out-dir", out, "writer.rs"], cwd=HERE, check=True)
    lib = out / "libtcp_greeting.rlib"
    obj = (out / "tcp_greeting.o").read_bytes()
    members = subprocess.check_output(["ar", "t", lib], text=True).splitlines()
    member, = [m for m in members if m.endswith(".o")]
    require(subprocess.check_output(["ar", "p", lib, member]) == obj, "driver object")
    subprocess.run([*rustc, "--extern", f"tcp_greeting={lib}", "check.rs",
                    "-o", out / "check"], cwd=HERE, check=True)
    subprocess.run([out / "check"], cwd=out, check=True)
    return unwind.Object(obj)


def function(obj, fragment):
    row, = [row for row in obj.functions() if any(fragment in n for n in row[0])]
    return row


def place(raw, start, fields, expected):
    """Place only compiler-issued rel32 fields, without reading the target."""
    require(set(fields) == set(expected), "relocation offsets")
    placed = bytearray(raw)
    for offset, (kind, symbol, addend) in fields.items():
        want_kind, want_symbol, destination = expected[offset]
        require((kind, symbol, addend) == (want_kind, want_symbol, -4), "relocation identity")
        opcode = b"\xe8" if kind == 4 else b"\xff\x15"
        require(raw[offset - len(opcode):offset] == opcode, "call opcode")
        require(raw[offset:offset + 4] == bytes(4), "nonzero compiler field")
        disp = destination + addend - (start + offset)
        require(-0x80000000 <= disp <= 0x7FFFFFFF, "rel32 displacement out of range")
        struct.pack_into("<i", placed, offset, disp)
    return bytes(placed)


def compare(image, obj, row, start, expected):
    (name,), section, offset, size = row
    frame = image.frame(start)
    require(offset == 0 and size == frame["range"] == len(obj.section(section)), "body extent")
    compiled = obj.frame(section, offset)
    require(compiled is not None and not unwind.differences(compiled, frame), "unwind record")
    raw = obj.section(section)
    fields = {off: (kind, obj.symbol(sym), add)
              for off, (kind, sym, add) in obj.relocations(section).items()}
    require(obj.rela[section][5] == 24 * len(fields), "duplicate or partial relocation")
    placed = place(raw, start, fields, expected)
    target = image.body(start, size)
    require(placed == target, "placed body")
    equal = sum(a == b for a, b in zip(raw, target))
    record = {
        "start": hex(start), "end": hex(start + size), "symbol": name,
        "fde": hex(frame["fde"]), "cie": hex(frame["cie_va"]), "cfa": frame["cfa"].hex(),
        "lsda": frame["lsda_va"], "object_hex": raw.hex(), "object_sha256": digest(raw),
        "raw_equal_bytes": equal, "placed_equal_bytes": size, "placed_sha256": digest(placed),
        "relocations": [
            {"offset": off, "kind": kind, "symbol": symbol, "addend": add,
             "destination": hex(expected[off][2])}
            for off, (kind, symbol, add) in sorted(fields.items())
        ],
    }
    return placed, record


def inspect(image, obj):
    writer = function(obj, "write_greeting")
    reserve = function(obj, "7reserve21do_reserve_and_handle")
    finish = function(obj, "11finish_grow")
    reserve_name, = reserve[0]
    finish_name, = finish[0]
    # Separate witnesses: the registered two-pass caller and the fixed-record
    # encoder's three reserve calls. Neither lies in the new comparison.
    for caller, sites, callee in (
        (0x232B9B0, [0x232BA08], WRITER),
        (0x2A01300, [0x2A014F9, 0x2A01520, 0x2A01547], RESERVE),
    ):
        for site in sites:
            require(caller <= site and site + 5 <= image.fdes[caller]["end"], "caller extent")
            op, displacement = struct.unpack("<Bi", image.body(site, 5))
            require(op == 0xe8 and site + 5 + displacement == callee, "caller edge")
    require(image.slots[ERROR_SLOT] == "0x141e264", "handle_error slot")
    require(image.fdes[FINISH]["end"] == 0x231DD79, "finish_grow extent")
    _, helper = compare(image, obj, reserve, RESERVE, {
        19: (9, ERROR, ERROR_SLOT), 96: (4, finish_name, FINISH), 138: (9, ERROR, ERROR_SLOT)
    })
    body, main = compare(image, obj, writer, WRITER,
                         {n: (4, reserve_name, RESERVE) for n in (125, 168, 225)})
    return body, {
        "target_sha256": unwind.SHA256, "writer": main, "reserve": helper,
        "finish_grow": {"local_length": finish[3], "target_length": image.frame(FINISH)["range"]},
        "new_windows": 1, "masks": [],
    }


def rebuild(image, out):
    result = inspect(image, build(out))
    for key in ("reserve", "writer"):
        row = result[1][key]
        size = row["placed_equal_bytes"]
        print(f"{row['start']}..{row['end']}: raw {row['raw_equal_bytes']}/{size}, "
              f"placed {size}/{size}, unwind equal, {len(row['relocations'])} relocations",
              flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the two packet outputs")
    args = parser.parse_args()
    image = unwind.load_target()
    require(unwind.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
            "wrong release")
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    print("RE-005 #3907 node #115", unwind.SHA256, flush=True)
    with tempfile.TemporaryDirectory(dir=work) as directory:
        out = Path(directory)
        result = rebuild(image, out / "first")
        require(rebuild(image, out / "second") == result, "two-build comparison")
    placed, record = result
    for name, data in (("placed.bin", placed),
                       ("records.json", (json.dumps(record, indent=2) + "\n").encode())):
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name + " differs from rebuild")
    print("Two builds agree. Registered candidate:", digest(placed))
    print("finish_grow (outside comparison):", record["finish_grow"])


if __name__ == "__main__":
    main()
