# SPDX-License-Identifier: MIT
"""RE-007, Linux x86-64 node #115. Only the independently written example is built."""
import argparse
import io
import re
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-007-node115-risk-mark-clear"
PRIOR = HERE.parent / "RE-007-node115-m-risk-a"
READER = runpy.run_path(str(BASE / "verify.py"))
import unwind_compare_115 as unwind  # noqa: E402

START, SIZE = 0x366CC80, 412
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NAME = "risk_mark_clear"
SHA = READER["sha"]
require = READER["bp"].require


def frame_data(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items() if k in unwind.FIELDS}


def compare_frame(frame, target):
    require(frame is not None and target is not None, "missing FDE")
    require(not unwind.differences(frame, target), "unwind fields changed")
    require(frame["range"] == SIZE and frame["personality"] == "rust_eh_personality", "frame range or personality")
    require(bool(frame["lsda"]) and not frame["types"], "expected cleanup table without type entries")
    print("equal normalized unwind", "CIE", len(frame["cie"]), "CFI", len(frame["cfa"]), "LSDA", len(frame["lsda"]))
    return frame_data(frame)


def checks(body, fields, target, frame):
    mask = {p for offset, width in fields for p in range(offset, offset + width)}
    require(len(mask) == 40 and len(fields) == 10, "mask extent")
    require(len(body) == len(target) == SIZE and unwind.same_code(body, fields, target), "body mismatch")
    require(sum(x == y for x, y in zip(body, target)) == 372, "object raw count")
    for offset in range(SIZE):
        if offset not in mask:
            broken = bytearray(body)
            broken[offset] ^= 1
            require(not unwind.same_code(bytes(broken), fields, target), "fixed-byte control")
    for idx in range(len(fields)):
        fewer = fields[:idx] + fields[idx + 1:]
        require(not unwind.same_code(body, fewer, target), "missing relocation")
    for key in ("cfa", "cie", "lsda"):
        bad = frame.copy()
        bad[key] = bytes([frame[key][0] ^ 1]) + frame[key][1:]
        require(unwind.differences(bad, frame) == [key], "metadata control")
    print("controls rejected: 372 fixed bytes, 10 dropped displacements, 3 unwind changes")


def verify_literal(obj, row, image):
    elf = ELFFile(io.BytesIO(obj))
    symbol, = elf.get_section_by_name(".symtab").get_symbol_by_name(row["symbol"])
    data = elf.get_section(symbol["st_shndx"]).data()
    offset = symbol["st_value"]
    literal = data[offset:offset + symbol["st_size"]]
    address = int(row["resolved"], 16)
    with io.BytesIO(image) as stream:
        file_offset, = ELFFile(stream).address_offsets(address, len(literal))
    require(address == 0x43AF28 and len(literal) == 60 and literal == image[file_offset:file_offset + 60],
            "diagnostic literal binding")
    print("diagnostic template", hex(address), len(literal), SHA(literal))


def compare_saved(payload):
    # Local compiler hashes vary with the Cargo checkout. The preceding
    # checks used the original symbols, including the local literal symbol.
    actual = json.loads(payload)
    saved = (HERE / "records.json").read_bytes()
    reference = json.loads(saved)
    before = reference["records"][0]["relocations"]
    after = actual["records"][0]["relocations"]
    for a, b in zip(before, after):
        if a["offset"] in (190, 234):
            prefix = a["symbol"].rsplit("17h", 1)[0]
            pattern = re.escape(prefix) + r"17h[0-9a-f]{16}E"
        elif a["offset"] == 251:
            pattern = r"\.Lanon\.[0-9a-f]{32}\.1"
        else:
            continue
        require(all(re.fullmatch(pattern, r["symbol"]) for r in (a, b)), "compiler-local symbol format")
        b["symbol"] = a["symbol"]
    require((json.dumps(actual, indent=2) + "\n").encode() == saved, "rebuilt record changed")


def run(obj=None, executable=None, write=False):
    require(READER["TARGET_SHA256"] == DIGEST, "target identity")
    native = READER["Target"]()
    target = native.read(START, SIZE)
    require(native.fde_extent(START) == SIZE, "complete target FDE")
    call = 0x447AD3A
    require(native.read(call, 1) == b"\xe8" and
            call + 5 + struct.unpack("<i", native.read(call + 1, 4))[0] == START, "open interest caller")
    prior = json.loads((PRIOR / "records.json").read_bytes())["records"][0]
    old = (PRIOR / "bodies.bin").read_bytes()
    require(len(old) == SIZE and SHA(old) == prior["source_body_sha256"], "prior object")
    original = READER["bp"].compare(old, target, READER["strip"](prior["relocations"]))
    require(original["non_relocation_difference_offsets"] == [143, 147], "prior negative control")
    print("node", DIGEST, "start", hex(START), "prior fixed-byte differences", [143, 147])

    if obj:
        data = obj.read_bytes()
        funcs = READER["functions"](data)
        origin = unwind.Object(data)
        (section, offset, size), = [(s, o, n) for names, s, o, n in origin.functions() if NAME in names]
        require(size == SIZE, "object symbol extent")
        raw, fields = origin.body(section, offset, size)
        compiled = origin.frame(section, offset)
        print("compiler object", SHA(data))
    else:
        saved = json.loads((HERE / "records.json").read_bytes())
        row, = saved["records"]
        raw = (HERE / "body.bin").read_bytes()
        fields = tuple((r["offset"], r["width"]) for r in row["relocations"])
        funcs = {NAME: (raw, row["relocations"])}
        compiled = None

    body, rows = READER["make_records"](READER["load_config"](), native, funcs)
    record, = rows
    require(body == raw and record["start"] == START and record["end"] == START + SIZE, "symbol extraction")
    require(record["relocation_qualified"] and not record["non_relocation_difference_offsets"], "qualification")
    require(READER["strip"](record["relocations"]) == READER["strip"](prior["relocations"]), "operand layout")
    require(fields == tuple((r["offset"], r["width"]) for r in prior["relocations"]), "independent fields")
    require([r["resolved"] for r in record["relocations"]] == [r["resolved"] for r in prior["relocations"]],
            "target displacements")
    require([i for i, (x, y) in enumerate(zip(old, body)) if x != y] == [143, 147], "only range predicate")
    print("full", SIZE, "raw", record["raw_equal_bytes"], "fixed", record["equal_non_relocation_bytes"],
          "object body", SHA(body))
    for r in record["relocations"]:
        print("operand", r["offset"], r["kind"], r["symbol"], r["resolved"])
    if obj:
        verify_literal(data, record["relocations"][3], native.blob)
    frame = unwind.load_target().frame(START)
    checks(body, fields, target, frame)
    measured = compare_frame(compiled, frame) if compiled is not None else frame_data(frame)
    if executable:
        linked = unwind.Image(executable.read_bytes())
        address = linked.symbols[NAME]
        section = linked.secs[".text"]
        pos = address - section["address"] + section["offset"]
        linked_body = linked.data[pos:pos + SIZE]
        require(unwind.same_code(linked_body, fields, target), "link-time code changes outside operands")
        print("linked", hex(address), "raw", sum(x == y for x, y in zip(linked_body, target)),
              "linked body", SHA(linked_body))
        compare_frame(linked.frame(address), frame)

    report = dict(binary_sha256=DIGEST, records=rows, compiled=measured, target=frame_data(frame))
    for name, payload in [("body.bin", body), ("records.json", (json.dumps(report, indent=2) + "\n").encode())]:
        if write:
            (HERE / name).write_bytes(payload)
        elif obj and name == "records.json":
            compare_saved(payload)
        else:
            require((HERE / name).read_bytes() == payload, "retained " + name)
        print(name, SHA(payload))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--object", type=Path)
    parser.add_argument("--linked", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not args.object:
        parser.error("writing records requires a fresh object")
    run(args.object, args.linked, args.write)
