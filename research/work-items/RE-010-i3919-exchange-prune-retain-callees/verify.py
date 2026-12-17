"""RE-010. Rebuild the exchange begin-block hook 0x2dcf770 and two of its callees; compare with node #115.

The hook prunes a timestamp store (VecDeque or BTreeMap) with the add_seconds deadline closure and shrinks
a small map back to a VecDeque. Callees: VecDeque::retain 0x24c2af0 and btree_map::ExtractIf::next 0x239afd0.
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
WORK = ROOT / "work/exchange115/prune-retain"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, load_registry, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT, PLT, PC32 = 9, 4, 2
HOOK = (0x2DCF770, 0x2DCFB59)
MAX = 0x4679D0
MSG, LOC = 0x457EE0, 0x64315C0
CODE = {
    "duration_from_seconds": (0x15ED960, "node115-fp-foundation-cadence-15ed960"),
    "overflowing_add_signed": (0x162A9A0, "node115-ovf-vendor-162a9a0"),
    "add_days": (0x16290D0, "node115-ovf-vendor-16290d0"),
    "panicking5panic": (0x1680E60, "node115-std-1680e60"),
    "remove_kv_tracking": (0x1D5C580, "node115-rust-vendor-w8-rust-alloc-1d5c580"),
    "6retain17h": (0x24C2AF0, "node115-fp-exchange-prune-vec-deque-retain-24c2af0"),
    "9from_iter17h": (0x235B5B0, "node115-fp-exchange-btree-collect-235b5b0"),
    "10dying_next17h": (0x2441210, "node115-rust-vendor-w5-rust-alloc-2441210"),
    "ExtractIf": (0x239AFD0, "node115-fp-exchange-prune-btree-extract-if-next-239afd0"),
    "_Unwind_Resume": (0x63F0A50, None),
}
SLOTS = {0x64E0F70: "duration_from_seconds", 0x64E0F78: "overflowing_add_signed",
         0x64E0AA0: "add_days", 0x64DF730: "panicking5panic"}


def max_fields(*offsets):
    return {off + d: (PC32, a, "max") for off in offsets for d, a in ((0, MAX + 4), (7, MAX + 8), (14, MAX))}


FUNCS = [
    dict(name="vec_deque_retain", start=0x24C2AF0, end=0x24C3044, marker="9vec_deque21VecDeque", marker2="6retain17h",
         callers=(0x2DCF812,),
         fields={0xC0: (GOT, 0x64E0F70, None), 0x127: (GOT, 0x64E0F78, None), 0x1C9: (GOT, 0x64E0AA0, None),
                 0x30D: (GOT, 0x64E0F70, None), 0x374: (GOT, 0x64E0F78, None), 0x419: (GOT, 0x64E0AA0, None),
                 0x53E: (PC32, MSG, "msg"), 0x545: (PC32, LOC, "loc"), 0x550: (GOT, 0x64DF730, None),
                 **max_fields(0x14E, 0x20B, 0x3A4, 0x45B)}),
    dict(name="btree_extract_if_next", start=0x239AFD0, end=0x239B31B, marker="map..ExtractIf", marker2="4next17h",
         callers=(0x2DCF9D6,),
         fields={0xAE: (GOT, 0x64E0F70, None), 0x108: (GOT, 0x64E0F78, None), 0x17D: (GOT, 0x64E0AA0, None),
                 0x309: (PLT, 0x1D5C580, "remove_kv_tracking"), **max_fields(0x1C0)}),
    dict(name="hook_prune", start=0x2DCF770, end=0x2DCFB59, marker="prune", marker2=None,
         callers=(0x2BEA088,),
         fields={0xA3: (PLT, 0x24C2AF0, "6retain17h"), 0x144: (PLT, 0x235B5B0, "9from_iter17h"),
                 0x1C7: (PLT, 0x2441210, "10dying_next17h"), 0x267: (PLT, 0x239AFD0, "ExtractIf"),
                 0x306: (PLT, 0x235B5B0, "9from_iter17h"), 0x397: (PLT, 0x2441210, "10dying_next17h"),
                 0x3E5: (PLT, 0x63F0A50, "_Unwind_Resume")}),
]
ADDEND = {GOT: -4, PLT: -4}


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
    found = {f["name"]: [] for f in FUNCS}
    for path in sorted((out / "release/deps").glob("exch.exch.*.rcgu.o")):
        obj = path.read_bytes()
        for symbols, body, _ in object_functions(obj):
            for f in FUNCS:
                if f["marker2"] is None and f["marker"] in symbols or f["marker2"] is not None and any(
                        f["marker"] in s and f["marker2"] in s for s in symbols):
                    found[f["name"]].append((body, operands_of(obj, symbols[0]), obj))
    for f in FUNCS:
        require(len(found[f["name"]]) == 1, "expected one rebuilt " + f["name"])
    return {k: v[0] for k, v in found.items()}


def read(image, address, size):
    at = image.offset(address)
    return bytes(image.blob[at:at + size])


def data_ok(image, role, obj, symbol):
    named = {s["name"]: s for s in sections(obj)}
    if role == "max":
        return "anon" in symbol and read(image, MAX, 12) == struct.pack("<III", 0x7FFFD6DE, 86399, 999999999)
    if role == "msg":
        text = b"assertion failed: i < self.len()"
        return symbol.startswith(".Lanon.") and text in obj and read(image, MSG, len(text)) == text
    if role == "loc":
        linked = read(image, LOC, 24)
        path = read(image, image.relative().get(LOC, 0), struct.unpack_from("<Q", linked, 8)[0])
        return (symbol in named and payload(obj, named[symbol])[8:] == linked[8:]
                and path.endswith(b"/library/alloc/src/collections/vec_deque/mod.rs") and path in obj)
    return False


def bind(func, body, operands, obj, linked, image, registry):
    start = func["start"]
    require(len(body) == len(linked) == func["end"] - start, "extent")
    require([op[0] for op in operands] == sorted(func["fields"]), "relocation offsets")
    bindings, masks = [], []
    for off, kind, addend, symbol in operands:
        want, dest, role = func["fields"][off]
        require(kind == want and (kind == PC32 or addend == ADDEND[kind]), "relocation")
        target = start + off + 4 + struct.unpack_from("<i", linked, off)[0]
        require(target == dest, "linked operand")
        row = {"offset": off, "address": hex(dest)}
        if kind == GOT:
            role = SLOTS[dest]
            value = image.relative().get(dest)
            require(value == CODE[role][0], "slot value")
            row["slot_value"] = hex(value)
        if kind in (GOT, PLT):
            require(role in symbol, "source symbol")
            if CODE[role][1] is not None:
                window = registry.get(CODE[role][1])
                require(window is not None and window["start"] == CODE[role][0], "registered callee")
                row["callee_window"] = CODE[role][1]
            require(kind == GOT or dest == CODE[role][0], "callee address")
        else:
            require(dest - 4 - addend in (MAX, MSG, LOC) and data_ok(image, role, obj, symbol), "source symbol")
        row["role"] = role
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


def controls(func, body, operands, obj, linked, image, registry):
    counts = {}
    for at in range(len(linked)):
        changed = bytearray(linked)
        changed[at] ^= 1
        reason = rejected(func, body, operands, obj, bytes(changed), image, registry)
        counts[reason] = counts.get(reason, 0) + 1
    n = 4 * len(func["fields"])
    require(counts == {"instruction mismatch": len(linked) - n, "linked operand": n}, "byte controls")
    for i in range(len(operands)):
        renamed = [*operands]
        renamed[i] = (*operands[i][:3], "other")
        reason = rejected(func, body, renamed, obj, linked, image, registry)
        require(reason == "source symbol", "symbol control")
        counts[reason] = counts.get(reason, 0) + 1
    return counts


def direct_callers(image, start):
    text = [s for s in sections(image.blob) if s["name"] == ".text"][0]
    found = []
    base, data = text["address"], payload(image.blob, text)
    at = data.find(b"\xe8")
    while at != -1:
        if at + 5 <= len(data) and base + at + 5 + struct.unpack_from("<i", data, at + 1)[0] == start:
            found.append(base + at)
        at = data.find(b"\xe8", at + 1)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image(expected=TARGET)
    relative = image.relative()
    image.relative = lambda: relative
    registry = {w["id"]: w for w in load_registry(ROOT)["windows"]}
    require(image.exact_fde(HOOK[0]) == HOOK, "hook FDE")
    first, second = build("a"), build("b")
    records, rebuilt, offset = [], b"", 0
    for func in FUNCS:
        start, end = func["start"], func["end"]
        require(image.exact_fde(start) == (start, end), "FDE")
        linked = read(image, start, end - start)
        body, operands, obj = first[func["name"]]
        require((body, operands) == second[func["name"]][:2], "second build differs")
        bindings, masks, metrics = bind(func, body, operands, obj, linked, image, registry)
        callers = direct_callers(image, start)
        require(tuple(callers) == func["callers"], "direct callers")
        require(func["name"] == "hook_prune" or all(HOOK[0] <= c < HOOK[1] for c in callers), "caller in hook")
        counts = controls(func, body, operands, obj, linked, image, registry)
        print(func["name"], hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside", len(masks), "operands,", counts)
        print("  direct callers", [hex(c) for c in callers], "two builds agree")
        records.append({"name": func["name"], "start": start, "end": end, "source_offset": offset,
                        "source_body_sha256": digest(body), "target_body_sha256": digest(linked),
                        "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
                        "comparison": metrics, "corruptions_rejected": counts,
                        "direct_callers": [hex(c) for c in callers]})
        rebuilt += body
        offset += len(body)
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "records": records}
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", rebuilt.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
