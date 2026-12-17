"""RE-010. Rebuild 15 serde_json PrettyFormatter SerializeStruct::serialize_field monomorphs called by
the exchange struct serializers of node #115; compare them with the binary.

Each body serializes one field with a constant key (3 or 30 bytes): Compound::Map check, the
out-of-line serialize_key, the inlined ": " write, the field value serializer, has_value = true.
The probe builds one body per key length; each target is compared with the body of its key length.
Every relocation is bound to its linked destination and every direct call site is pinned.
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
WORK = ROOT / "work/exchange115/serialize-field-pretty"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, load_registry, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT, PLT, PC32 = 9, 4, 2
SIZE = 201
UNREACHABLE = b"internal error: entered unreachable code"
ROLES = {0x17: "key", 0x21: "serialize_key", 0x5B: "value", 0x89: "error_syntax", 0x92: "unreachable_msg",
         0x99: "location", 0xA4: "panic", 0xBC: "do_reserve"}
KINDS = {"key": PC32, "serialize_key": PLT, "value": PLT, "error_syntax": GOT, "unreachable_msg": PC32,
         "location": PC32, "panic": GOT, "do_reserve": PLT}
SYMBOL = {"key": ".rodata", "serialize_key": "Compound", "value": "6helper", "error_syntax": "5Error6syntax",
          "unreachable_msg": "anon.", "location": "anon.", "panic": "9panicking5panic",
          "do_reserve": "do_reserve_and_handle"}
COPY = {
    "a": {"serialize_key": (0x26077C0, "node115-w5-thinlto-vendored-crates-26077c0"),
          "error_syntax": (0x5C54800, "node115-thinlto-5c54800"), "unreachable_msg": (0x5F2167, None),
          "location": (0x6433BB0, None), "panic": (0x1680E60, "node115-std-1680e60"),
          "do_reserve": (0x231E050, "node115-coll-w12-231e050")},
    "b": {"serialize_key": (0x510D230, "node115-w5-thinlto-vendored-crates-510d230"),
          "error_syntax": (0x5C54800, "node115-thinlto-5c54800"), "unreachable_msg": (0x91C251, None),
          "location": (0x64A1EB8, None), "panic": (0x1680E60, "node115-std-1680e60"),
          "do_reserve": (0x5963A10, "node115-coll-w12-5963a10")},
}
FUNCS = [
    (0x282D080, "a", "ots", 0x5F6B7A, 0x2560680, (0x275B78E,)),
    (0x282D220, "a", "tto", 0x5F6B74, 0x2574B30, (0x275B765,)),
    (0x282D6A0, "a", "otq", 0x5F6B77, 0x252FD60, (0x275B778,)),
    (0x282D770, "a", "qts", 0x5F6B7D, 0x2574480, (0x275B7A7,)),
    (0x293AA60, "a", "user_to_pending_agent_removals", 0x5FF6B1, 0x252E4F0, (0x2897562,)),
    (0x2B6E9D0, "a", "qus", 0x604FD3, 0x254FA00, (0x2A8B689,)),
    (0x2B6EB70, "a", "uac", 0x604FD9, 0x255B5E0, (0x2A8B6B9,)),
    (0x2B6EC80, "a", "ust", 0x604FC4, 0x255D390, (0x2A8B5FB,)),
    (0x4E0A690, "b", "ots", 0x916869, 0x504F070, (0x4D7C7BE,)),
    (0x4E0A760, "b", "tto", 0x916863, 0x50175A0, (0x4D7C795,)),
    (0x4E0A980, "b", "qts", 0x91686C, 0x5037DC0, (0x4D7C7D7,)),
    (0x4E0AB50, "b", "user_to_pending_agent_removals", 0x9169B7, 0x5011AE0, (0x4D6FBC2,)),
    (0x4E0B0F0, "b", "otq", 0x916866, 0x50175A0, (0x4D7C7A8,)),
    (0x5670AD0, "b", "ust", 0x929376, 0x5017C20, (0x55E962B, 0x55E9ABB)),
    (0x5671C10, "b", "uac", 0x92938B, 0x500A170, (0x55E9715, 0x55E9BA5)),
]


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
    by_len = {}
    for path in sorted((out / "release/deps").glob("exch_ser.*.rcgu.o")):
        if path.name.endswith(".rcgu.o.rcgu.o"):
            continue
        obj = path.read_bytes()
        for symbols, body, _ in object_functions(obj):
            if "SerializeStruct$GT$15serialize_field" in symbols[0] and len(body) == SIZE:
                key_len = struct.unpack_from("<I", body, 0x1C)[0]
                by_len.setdefault(key_len, []).append((body, operands_of(obj, symbols[0])))
    rebuilt = {}
    for key_len, rows in by_len.items():
        require(len({body for body, _ in rows}) == 1, "one rebuilt body per key length")
        layout = {tuple((o[0], o[1], o[2], o[3].split("17h")[0].split(".llvm")[0]) for o in ops) for _, ops in rows}
        require(len({tuple(o[:3] for o in ops) for ops in layout}) == 1, "operand layout")
        rebuilt[key_len] = rows[0]
    return rebuilt


def read(image, address, size):
    at = image.offset(address)
    return bytes(image.blob[at:at + size])


def bind(func, body, operands, linked, image, registry):
    start, copy, key, key_at, value, _ = func
    shared = COPY[copy]
    require(len(body) == len(linked) == SIZE, "extent")
    require([op[0] for op in operands] == sorted(ROLES), "relocation offsets")
    bindings, masks = [], []
    for off, kind, addend, symbol in operands:
        role = ROLES[off]
        require(kind == KINDS[role] and addend == -4, "relocation")
        dest = start + off + 4 + struct.unpack_from("<i", linked, off)[0]
        row = {"offset": off, "role": role, "address": hex(dest)}
        if role == "key":
            require(dest == key_at and read(image, dest, len(key)) == key.encode(), "linked operand")
            row["text"] = key
        elif role == "value":
            require(dest == value and image.exact_fde(dest)[0] == dest, "linked operand")
        else:
            code, window_id = shared[role]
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
    require(struct.unpack_from("<I", linked, 0x1C)[0] == len(key), "key length")
    metrics = compare(body, linked, masks)
    require(metrics["relocation_qualified"], "instruction mismatch")
    return bindings, masks, metrics


def rejected(*args):
    try:
        bind(*args)
    except ValueError as error:
        return str(error)
    raise ValueError("accepted corruption")


def controls(func, body, operands, linked, image, registry):
    counts = {}
    for at in range(len(linked)):
        changed = bytearray(linked)
        changed[at] ^= 1
        reason = rejected(func, body, operands, bytes(changed), image, registry)
        counts[reason] = counts.get(reason, 0) + 1
    n = 4 * len(ROLES)
    require(counts == {"instruction mismatch": len(linked) - n - 4, "linked operand": n, "key length": 4},
            "byte controls")
    for i in range(len(operands)):
        renamed = [*operands]
        renamed[i] = (*operands[i][:3], "other")
        reason = rejected(func, body, renamed, linked, image, registry)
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
    first, second = build("a"), build("b")
    require({k: v[0] for k, v in first.items()} == {k: v[0] for k, v in second.items()}, "second build differs")
    rebuilt, offsets = b"", {}
    for key_len in sorted({len(func[2]) for func in FUNCS}):
        offsets[key_len] = len(rebuilt)
        rebuilt += first[key_len][0]
    records = []
    for func in FUNCS:
        start, key, callers = func[0], func[2], func[5]
        require(image.exact_fde(start) == (start, start + SIZE), "FDE")
        linked = read(image, start, SIZE)
        body, operands = first[len(key)]
        bindings, masks, metrics = bind(func, body, operands, linked, image, registry)
        found = direct_callers(image, start)
        require(tuple(found) == callers, "direct callers")
        owners = []
        for site in found:
            owner = [w["id"] for w in exchange if w["start"] <= site < w["end"]]
            require(len(owner) == 1, "caller outside exchange")
            owners.append(owner[0])
        counts = controls(func, body, operands, linked, image, registry)
        print(hex(start), repr(key), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside", len(masks), "operands,", counts)
        print("  call sites", [hex(c) for c in found], "in", owners)
        records.append({"name": "serialize_field_" + key, "start": start, "end": start + SIZE,
                        "source_offset": offsets[len(key)], "source_body_sha256": digest(body),
                        "target_body_sha256": digest(linked), "target_hex": linked.hex(), "relocations": masks,
                        "bindings": bindings, "comparison": metrics, "corruptions_rejected": counts,
                        "direct_callers": [hex(c) for c in found], "caller_windows": owners})
    print("two builds agree;", len(records), "functions,", sum(r["end"] - r["start"] for r in records), "bytes")
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "records": records}
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", rebuilt.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
