"""RE-010. Rebuild the serde_json PrettyFormatter SerializeMap::serialize_entry for an Option<T> field
value, called three times by the exchange ExchangeState serializer; compare it with node #115.

The key is a parameter (three keys share this monomorph): serialize_key, the inlined ": " write,
"null" for None (u32 niche tag 2), else T::serialize (0x3be5e80), has_value = true. Every
relocation is bound to its linked destination and every direct call site is pinned.
"""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/serialize-entry-option"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, load_registry, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT, PLT, PC32 = 9, 4, 2
SIZE = 233
START = 0x464C5B0
CALLERS = (0x3C2F9C1, 0x3C2F9EF, 0x3C2FA1D)
UNREACHABLE = b"internal error: entered unreachable code"
ROLES = {0x0C: "serialize_key", 0x73: "value", 0x91: "unreachable_msg", 0x98: "location", 0xA3: "panic",
         0xBB: "do_reserve", 0xDC: "do_reserve"}
KINDS = {"serialize_key": PLT, "value": PLT, "unreachable_msg": PC32, "location": PC32, "panic": GOT,
         "do_reserve": PLT}
SYMBOL = {"serialize_key": "Compound", "value": "exch_ser..E$u20$as$u20$serde_core..ser..Serialize",
          "unreachable_msg": "anon.", "location": "anon.", "panic": "9panicking5panic",
          "do_reserve": "do_reserve_and_handle"}
CODE = {"serialize_key": (0x4713BA0, "node115-w5-thinlto-vendored-crates-4713ba0"),
        "value": (0x3BE5E80, "node115-fp-ser3-dex-registry-3be5e80"),
        "unreachable_msg": (0x7DB8E6, None), "location": (0x6493AD0, None),
        "panic": (0x1680E60, "node115-std-1680e60"), "do_reserve": (0x43BD910, "node115-coll-w12-43bd910")}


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
                    "--manifest-path", HERE / "probe/Cargo.toml", "--lib", "--target-dir", out, "--", "-Csave-temps"],
                   check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
    found = []
    for path in sorted((out / "release/deps").glob("exch_ser.*.rcgu.o")):
        if path.name.endswith(".rcgu.o.rcgu.o"):
            continue
        obj = path.read_bytes()
        for symbols, body, _ in object_functions(obj):
            if "SerializeMap15serialize_entry" in symbols[0] and len(body) == SIZE:
                found.append((body, operands_of(obj, symbols[0])))
    require(len(found) == 1, "expected one rebuilt serialize_entry")
    return found[0]


def read(image, address, size):
    at = image.offset(address)
    return bytes(image.blob[at:at + size])


def bind(body, operands, linked, image, registry):
    require(len(body) == len(linked) == SIZE, "extent")
    require([op[0] for op in operands] == sorted(ROLES), "relocation offsets")
    bindings, masks = [], []
    for off, kind, addend, symbol in operands:
        role = ROLES[off]
        require(kind == KINDS[role] and addend == -4, "relocation")
        dest = START + off + 4 + struct.unpack_from("<i", linked, off)[0]
        code, window_id = CODE[role]
        row = {"offset": off, "role": role, "address": hex(dest)}
        if kind == GOT:
            require(image.relative().get(dest) == code, "linked operand")
            row["slot_value"] = hex(code)
        else:
            require(dest == code, "linked operand")
        if role == "unreachable_msg":
            require(read(image, dest, len(UNREACHABLE)) == UNREACHABLE, "linked operand")
        if window_id is not None:
            window = registry.get(window_id)
            require(window is not None and window["start"] == code, "registered callee")
            row["callee_window"] = window_id
        require(SYMBOL[role] in symbol, "source symbol")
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


def controls(body, operands, linked, image, registry):
    counts = {}
    for at in range(len(linked)):
        changed = bytearray(linked)
        changed[at] ^= 1
        reason = rejected(body, operands, bytes(changed), image, registry)
        counts[reason] = counts.get(reason, 0) + 1
    n = 4 * len(ROLES)
    require(counts == {"instruction mismatch": len(linked) - n, "linked operand": n}, "byte controls")
    for i in range(len(operands)):
        renamed = [*operands]
        renamed[i] = (*operands[i][:3], "other")
        reason = rejected(body, renamed, linked, image, registry)
        require(reason == "source symbol", "symbol control")
        counts[reason] = counts.get(reason, 0) + 1
    return counts


def direct_callers(image, start):
    text = [s for s in sections(image.blob) if s["name"] == ".text"][0]
    found = []
    base, data = text["address"], payload(image.blob, text)
    for opcode in (b"\xe8", b"\xe9"):
        at = data.find(opcode)
        while at != -1:
            if at + 5 <= len(data) and base + at + 5 + struct.unpack_from("<i", data, at + 1)[0] == start:
                found.append(base + at)
            at = data.find(opcode, at + 1)
    return sorted(found)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image(expected=TARGET)
    relative = image.relative()
    image.relative = lambda: relative
    windows = load_registry(ROOT)["windows"]
    registry = {w["id"]: w for w in windows}
    exchange = [w for w in windows if w["component"] == "exchange" and w["target"] == "node115"]
    (body, operands), second = build("a"), build("b")
    require(body == second[0] and operands == second[1], "second build differs")
    require(image.exact_fde(START) == (START, START + SIZE), "FDE")
    linked = read(image, START, SIZE)
    bindings, masks, metrics = bind(body, operands, linked, image, registry)
    found = direct_callers(image, START)
    require(tuple(found) == CALLERS, "direct callers")
    owners = []
    for site in found:
        owner = [w["id"] for w in exchange if w["start"] <= site < w["end"]]
        require(len(owner) == 1, "caller outside exchange")
        owners.append(owner[0])
    counts = controls(body, operands, linked, image, registry)
    print(hex(START), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
          metrics["non_relocation_bytes"], "outside", len(masks), "operands,", counts)
    print("  call sites", [hex(c) for c in found], "in", owners, "; two builds agree")
    record = {"name": "serialize_entry_option", "start": START, "end": START + SIZE, "source_offset": 0,
              "source_body_sha256": digest(body), "target_body_sha256": digest(linked), "target_hex": linked.hex(),
              "relocations": masks, "bindings": bindings, "comparison": metrics, "corruptions_rejected": counts,
              "direct_callers": [hex(c) for c in found], "caller_windows": owners}
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "records": [record]}
    for name, data in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
