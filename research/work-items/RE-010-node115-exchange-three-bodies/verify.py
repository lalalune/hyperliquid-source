"""RE-010. Rebuild three exchange FDEs and compare them with node #115."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/three-bodies"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MAX = struct.pack("<iII", 0x7fffd6de, 86399, 999999999)
GOT, PC, PLT = 9, 2, 4
# Field offset: kind, addend, linked address, then
#   GOT: slot value and source symbol
#   PLT: source symbol
#   PC:  four constant bytes, or None for data whose contents differ by design
BODIES = {
    "cooldown": (0x2c59360, 0x2c59471, "13past_cooldown17h", {
        0x3e: (GOT, -4, 0x64e0f78, 0x162a9a0, "NaiveTime22overflowing_add_signed"),
        0xa9: (GOT, -4, 0x64e0aa0, 0x16290d0, "NaiveDate8add_days"),
        0xd3: (PC, -4, 0x4679d0, MAX[:4], "latest date"),
        0xda: (PC, 4, 0x4679d8, MAX[8:], "latest nanoseconds"),
        0xe1: (PC, 0, 0x4679d4, MAX[4:8], "latest second of day")}),
    "vote": (0x2420b60, 0x2420c88, "11clear_round17h", {
        0x10: (GOT, -4, 0x64dfff8, 0x64efc80, "CHAIN_THREE"),
        0x19: (GOT, -4, 0x64e0000, 0x64efcb0, "OTHER_CHAINS"),
        0x47: (PLT, -4, 0x2463400, None, "clone_subtree"),
        0x66: (PC, -4, 0x642fa80, None, "LazyLock closure vtable"),
        0x6d: (PC, -4, 0x642faa8, None, "LazyLock location"),
        0x80: (GOT, -4, 0x64df9f0, 0x5c87d50, "Once4call"),
        0xc9: (PC, -4, 0x642fa50, None, "removal call location"),
        0xd8: (PLT, -4, 0x28abef0, None, "Votes6remove"),
        0xea: (PLT, -4, 0x24726c0, None, "drop_in_place"),
        0xf4: (PLT, -4, 0x24726c0, None, "drop_in_place"),
        0x103: (PC, -4, 0x64304c0, None, "BTreeMap clone unwrap location"),
        0x109: (GOT, -4, 0x64df830, 0x1680c10, "unwrap_failed"),
        0x116: (PLT, -4, 0x24726c0, None, "drop_in_place"),
        0x11e: (PLT, -4, 0x63f0a50, None, "_Unwind_Resume"),
        0x124: (GOT, -4, 0x64df4c0, 0x1680cab, "panic_in_cleanup")}),
    "leg": (0x36939f0, 0x3693bc1, "9check_leg17h", {
        0xc0: (PLT, -4, 0x455b7b0, None, "binary_search_by"),
        0x12f: (GOT, -4, 0x64dfaf8, 0x63efec0, "__udivti3"),
        0x19f: (PLT, -4, 0x4217e60, None, "7rounded17h")}),
}


def constants(obj):
    """Defined data symbols of one object, by name."""
    secs = sections(obj)
    named = {s["name"]: s for s in secs}
    if ".symtab" not in named:
        return {}
    strings, symbols = payload(obj, named[".strtab"]), payload(obj, named[".symtab"])
    rows = {}
    for name, info, _, index, value, size in struct.iter_unpack("<IBBHQQ", symbols):
        if info & 15 == 1 and 0 < index < len(secs):
            label = strings[name:strings.index(0, name)].decode()
            rows[label] = payload(obj, secs[index])[value:value + size]
    return rows


def operands_of(obj, symbol):
    """object_operands, with section symbols named after their section."""
    secs = sections(obj)
    named = {s["name"]: s for s in secs}
    symbols = payload(obj, named[".symtab"])
    rows = []
    relocs = struct.iter_unpack("<QQq", payload(obj, named[".rela.text." + symbol]))
    for op, (_, info, _) in zip(object_operands(obj, symbol), relocs, strict=True):
        index = struct.unpack_from("<H", symbols, 24 * (info >> 32) + 6)[0]
        rows.append((*op[:3], op[3] or secs[index]["name"], op[4]))
    return rows


def cargo(out, binary, cfg=()):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "--bin", binary,
                    "--target-dir", out, "--", "-Csave-temps", *cfg],
                   check=True, cwd=ROOT, stderr=subprocess.DEVNULL)
    return [p.read_bytes() for p in (out / "release/deps").glob(f"{binary}-*.rcgu.o")]


def rustc(out):
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
                    "-Ccodegen-units=1", "--crate-type=rlib", "--emit=obj", "-Adead_code",
                    (HERE / "leg.rs").relative_to(ROOT), "--out-dir", out], check=True, cwd=ROOT)
    return [(out / "leg.o").read_bytes()]


def function(objects, marker):
    found, data = [], {}
    for obj in objects:
        data |= constants(obj)
        for symbols, body, _ in object_functions(obj):
            if any(marker in s for s in symbols):
                found.append((body, operands_of(obj, symbols[0])))
    require(len(found) == 1, "expected one rebuilt function")
    body, operands = found[0]
    # A constant can be defined in the object of the crate that exports it.
    return body, [(*op[:4], op[4] or data.get(op[3], b"")) for op in operands]


def build(name):
    objects = {b: cargo(WORK / name, b) for b in ("cooldown", "vote")}
    objects["leg"] = rustc(WORK / name)
    return {b: function(objects[b], BODIES[b][2]) for b in BODIES}


def bind(key, body, operands, linked, image, relative):
    """Check every linked operand, then every byte outside those fields."""
    start, end, _, fields = BODIES[key]
    require(len(body) == len(linked) == end - start, "extent")
    require([op[0] for op in operands] == sorted(fields), "relocation offsets")
    bindings, masks = [], []
    for off, kind, addend, symbol, local in operands:
        want_kind, want_addend, dest, value, role = fields[off]
        require((kind, addend) == (want_kind, want_addend), "relocation")
        require(start + off + 4 + struct.unpack_from("<i", linked, off)[0] == dest, "linked operand")
        row = {"offset": off, "address": hex(dest), "role": role}
        if kind == GOT:
            require(role in symbol, "source symbol")
            require(relative.get(dest) == value, "slot value")
            row["slot_value"] = hex(value)
        elif kind == PLT:
            require(role in symbol, "source symbol")
        elif value is not None:
            at = image.offset(dest)
            require(image.blob[at:at + 4] == value, "target constant")
            # The operand is symbol + addend + 4.
            require(local[addend + 4:addend + 8] == value, "source constant")
            row["constant_hex"] = value.hex()
        else:
            row["contents_compared"] = False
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


def controls(key, body, operands, linked, image, relative):
    counts = {}
    fields = BODIES[key][3]
    for at in range(len(linked)):
        changed = bytearray(linked)
        changed[at] ^= 1
        reason = rejected(key, body, operands, changed, image, relative)
        counts[reason] = counts.get(reason, 0) + 1
    require(counts == {"instruction mismatch": len(linked) - 4 * len(fields),
                       "linked operand": 4 * len(fields)}, "byte controls")
    for i, (off, (kind, _, dest, value, _)) in enumerate(sorted(fields.items())):
        if kind == GOT:
            reason = rejected(key, body, operands, linked, image, relative | {dest: value + 1})
            require(reason == "slot value", "slot control")
            counts[reason] = counts.get(reason, 0) + 1
        if kind in (GOT, PLT):
            renamed = [*operands]
            renamed[i] = (*operands[i][:3], "other", operands[i][4])
            reason = rejected(key, body, renamed, linked, image, relative)
            require(reason == "source symbol", "symbol control")
            counts[reason] = counts.get(reason, 0) + 1
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image(expected=TARGET)
    relative = image.relative()
    built = build("a")
    require(built == build("b"), "second build differs")
    rows, code = [], b""
    for key, (start, end, _, _) in BODIES.items():
        require(image.exact_fde(start) == (start, end), "FDE")
        at = image.offset(start)
        linked = image.blob[at:at + end - start]
        body, operands = built[key]
        bindings, masks, metrics = bind(key, body, operands, linked, image, relative)
        rows.append({"name": key, "start": start, "end": end, "source_offset": len(code),
                     "source_body_sha256": digest(body), "target_body_sha256": digest(linked),
                     "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
                     "comparison": metrics,
                     "corruptions_rejected": controls(key, body, operands, linked, image, relative)})
        code += body
        print(key, hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside operands,", rows[-1]["corruptions_rejected"])
    local, _ = function(cargo(WORK / "local", "cooldown", ["--cfg", "local_helper"]), BODIES["cooldown"][2])
    require(len(local) != len(built["cooldown"][0]), "same-crate control has the target extent")
    print("two builds agree, same-crate cooldown control", len(local), "bytes")
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "records": rows,
             "same_crate_cooldown_control": {"size": len(local), "sha256": digest(local)}}
    for name, data in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
