"""RE-010. Rebuild the exchange-only callee 0x235b5b0 and compare it with node #115."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/btree-collect"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT, PLT = 9, 4
START, END = 0x235B5B0, 0x235B851
CALLERS = (0x2DCF8B3, 0x2DCFA75)
H_DYING = 0x2441210
FIELDS = {  # offset: (kind, linked address, GOT slot value or None, source symbol fragment)
    0x40: (GOT, 0x64DF498, 0x141E264, "handle_error"),
    0x56: (GOT, 0x64DF480, 0x6355830, "_rjem_malloc"),
    0x127: (PLT, H_DYING, None, "dying_next"),
    0x197: (PLT, H_DYING, None, "dying_next"),
    0x1DB: (PLT, 0x231E050, None, "do_reserve_and_handle"),
    0x205: (PLT, H_DYING, None, "dying_next"),
    0x215: (GOT, 0x64DF4C0, 0x1680CAB, "panic_in_cleanup"),
    0x237: (PLT, H_DYING, None, "dying_next"),
    0x247: (GOT, 0x64DF4C0, 0x1680CAB, "panic_in_cleanup"),
    0x265: (GOT, 0x64DF4A0, 0x635DE30, "_rjem_sdallocx"),
    0x26D: (PLT, 0x63F0A50, None, "_Unwind_Resume"),
    0x287: (PLT, H_DYING, None, "dying_next"),
    0x297: (PLT, 0x63F0A50, None, "_Unwind_Resume"),
    0x29D: (GOT, 0x64DF4C0, 0x1680CAB, "panic_in_cleanup"),
}


def operands_of(obj, symbol):
    secs = sections(obj)
    named = {s["name"]: s for s in secs}
    symbols = payload(obj, named[".symtab"])
    rows = []
    relocs = struct.iter_unpack("<QQq", payload(obj, named[".rela.text." + symbol]))
    for op, (_, info, _) in zip(object_operands(obj, symbol), relocs, strict=True):
        index = struct.unpack_from("<H", symbols, 24 * (info >> 32) + 6)[0]
        rows.append((*op[:3], op[3] or secs[index]["name"]))
    return rows


def build(name):
    out = WORK / name
    env = {**os.environ, "RUSTFLAGS": "-C link-arg=-Wl,--unresolved-symbols=ignore-all"}
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", out, "--", "-Csave-temps"],
                   check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
    found = []
    for path in sorted((out / "release/deps").glob("exch.exch.*.rcgu.o")):
        obj = path.read_bytes()
        for symbols, body, _ in object_functions(obj):
            if any("spec_from_iter" in s and "9from_iter17h" in s for s in symbols):
                found.append((body, operands_of(obj, symbols[0])))
    require(len(found) == 1, "expected one rebuilt from_iter")
    return found[0]


def bind(body, operands, linked, relative):
    require(len(body) == len(linked) == END - START, "extent")
    require([op[0] for op in operands] == sorted(FIELDS), "relocation offsets")
    bindings, masks = [], []
    for off, kind, addend, symbol in operands:
        want, dest, value, role = FIELDS[off]
        require((kind, addend) == (want, -4), "relocation")
        require(START + off + 4 + struct.unpack_from("<i", linked, off)[0] == dest, "linked operand")
        require(role in symbol, "source symbol")
        row = {"offset": off, "address": hex(dest), "role": role}
        if kind == GOT:
            require(relative.get(dest) == value, "slot value")
            row["slot_value"] = hex(value)
        bindings.append(row)
        masks.append({"offset": off, "kind": kind, "addend": addend, "width": 4})
    metrics = compare(body, linked, masks)
    require(metrics["relocation_qualified"], "instruction mismatch")
    return bindings, masks, metrics


def rejected(*args):
    try:
        bind(*args)
    except ValueError as error:
        return str(error)
    raise ValueError("accepted corruption")


def controls(body, operands, linked, relative):
    counts = {}
    for at in range(len(linked)):
        changed = bytearray(linked)
        changed[at] ^= 1
        reason = rejected(body, operands, changed, relative)
        counts[reason] = counts.get(reason, 0) + 1
    require(counts == {"instruction mismatch": len(linked) - 4 * len(FIELDS),
                       "linked operand": 4 * len(FIELDS)}, "byte controls")
    for i, (off, (kind, dest, value, _)) in enumerate(sorted(FIELDS.items())):
        if kind == GOT:
            reason = rejected(body, operands, linked, relative | {dest: value + 1})
            require(reason == "slot value", "slot control")
            counts[reason] = counts.get(reason, 0) + 1
        renamed = [*operands]
        renamed[i] = (*operands[i][:3], "other")
        reason = rejected(body, renamed, linked, relative)
        require(reason == "source symbol", "symbol control")
        counts[reason] = counts.get(reason, 0) + 1
    return counts


def direct_callers(image):
    text = [s for s in sections(image.blob) if s["name"] == ".text"][0]
    found = []
    base, data = text["address"], payload(image.blob, text)
    at = data.find(b"\xe8")
    while at != -1:
        if at + 5 <= len(data) and base + at + 5 + struct.unpack_from("<i", data, at + 1)[0] == START:
            found.append(base + at)
        at = data.find(b"\xe8", at + 1)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image(expected=TARGET)
    relative = image.relative()
    require(image.exact_fde(START) == (START, END), "FDE")
    at = image.offset(START)
    linked = image.blob[at:at + END - START]
    body, operands = build("a")
    require((body, operands) == build("b"), "second build differs")
    bindings, masks, metrics = bind(body, operands, linked, relative)
    callers = direct_callers(image)
    require(tuple(callers) == CALLERS, "direct callers")
    counts = controls(body, operands, linked, relative)
    print("from_iter", hex(START), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
          metrics["non_relocation_bytes"], "outside operands,", counts)
    print("direct callers", [hex(c) for c in callers], "two builds agree")
    record = {"name": "btree_into_iter_collect", "start": START, "end": END, "source_offset": 0,
              "source_body_sha256": digest(body), "target_body_sha256": digest(linked),
              "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
              "comparison": metrics, "corruptions_rejected": counts,
              "direct_callers": [hex(c) for c in callers]}
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "records": [record]}
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", body.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n", encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
