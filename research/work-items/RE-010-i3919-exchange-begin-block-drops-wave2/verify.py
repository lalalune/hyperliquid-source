"""RE-010. Rebuild five exchange begin-block drop functions and compare them with node #115.

Four target FDEs have one direct caller, inside the exchange begin-block body 0x2bdf8f0;
the VecDeque drop 0x24fee80 has six pinned call sites, all reached only from that body.
Element and value types are stand-ins of the same size and alignment; only the layout, niche
and drop structure are fixed by the target bytes.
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
WORK = ROOT / "work/exchange115/begin-block-drops-wave2"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, load_registry, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT, PLT = 9, 4
BEGIN_BLOCK = (0x2BDF8F0, 0x2BEAFA1)
SDALLOCX_SLOT = 0x64DF4A0
CODE = {
    "_rjem_sdallocx": (0x635DE30, "node115-native-w3-tls-0320"),
    "map_drop_store": (0x2474870, "node115-rsc-2474870"),
    "map_drop_set": (0x247A370, "node115-rsc-247a370"),
    "map_drop_store112": (0x247A840, None),
    "vec_deque_drop": (0x24FEE80, None),
    "_Unwind_Resume": (0x63F0A50, None),
    "drop_u64_e104": (0x24AAF80, "node115-rsc-24aaf80"),
}
SYMBOL = {
    "_rjem_sdallocx": "_rjem_sdallocx",
    "map_drop_store": "btree..map..BTreeMap",
    "map_drop_set": "btree..map..BTreeMap",
    "map_drop_store112": "btree..map..BTreeMap",
    "vec_deque_drop": "vec_deque..VecDeque",
    "_Unwind_Resume": "_Unwind_Resume",
    "drop_u64_e104": "drop_in_place$LT$$LP$u64$C$exch..E104$RP$",
}
S = (GOT, "_rjem_sdallocx")
FUNCS = [
    dict(name="drop_option_store", start=0x2CA2D10, end=0x2CA2D49, marker="Option$LT$exch..Store$GT$",
         fields={0x2B: S, 0x35: (PLT, "map_drop_store")}),
    dict(name="drop_set21", start=0x2C87230, end=0x2C8725B, marker="exch..Set21$GT$",
         fields={0x10: (PLT, "map_drop_set"), 0x26: S}),
    dict(name="drop_pair16", start=0x2C8B060, end=0x2C8B098, marker="exch..Pair16$GT$",
         fields={0x18: S, 0x32: S}),
    dict(name="vec_deque_drop_e104", start=0x24FEE80, end=0x24FEF20,
         marker="VecDeque$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop",
         fields={0x64: (PLT, "drop_u64_e104"), 0x84: (PLT, "drop_u64_e104")},
         callers=(0x23654B1, 0x2365520, 0x2BE759E, 0x2C8C881, 0x2C8CEF8, 0x2DC85FE)),
    dict(name="drop_store112", start=0x2C8C860, end=0x2C8C8C6, marker="exch..Store112$GT$",
         fields={0x1A: (PLT, "map_drop_store112"), 0x22: (PLT, "vec_deque_drop"), 0x3C: S, 0x5A: S,
                 0x62: (PLT, "_Unwind_Resume")}),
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
                    "--manifest-path", HERE / "probe/Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", out, "--", "-Csave-temps"],
                   check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
    found = {f["name"]: [] for f in FUNCS}
    for path in sorted((out / "release/deps").glob("exch.exch.*.rcgu.o")):
        obj = path.read_bytes()
        for symbols, body, _ in object_functions(obj):
            for f in FUNCS:
                if f["name"] == "vec_deque_drop_e104":
                    hit = len(body) == f["end"] - f["start"] and any(f["marker"] in s for s in symbols)
                else:
                    hit = any("drop_in_place" in s and f["marker"] in s for s in symbols)
                if hit:
                    found[f["name"]].append((body, operands_of(obj, symbols[0])))
    for f in FUNCS:
        require(len(found[f["name"]]) == 1, "expected one rebuilt " + f["name"])
    return {k: v[0] for k, v in found.items()}


def read(image, address, size):
    at = image.offset(address)
    return bytes(image.blob[at:at + size])


def bind(func, body, operands, linked, image, registry):
    start = func["start"]
    require(len(body) == len(linked) == func["end"] - start, "extent")
    require([op[0] for op in operands] == sorted(func["fields"]), "relocation offsets")
    bindings, masks = [], []
    for off, kind, addend, symbol in operands:
        want, role = func["fields"][off]
        require(kind == want and addend == -4, "relocation")
        dest = start + off + 4 + struct.unpack_from("<i", linked, off)[0]
        code, window_id = CODE[role]
        row = {"offset": off, "role": role, "address": hex(dest)}
        if kind == GOT:
            require(dest == SDALLOCX_SLOT, "linked operand")
            require(image.relative().get(dest) == code, "slot value")
            row["slot_value"] = hex(code)
        else:
            require(dest == code, "linked operand")
        require(SYMBOL[role] in symbol, "source symbol")
        if window_id is not None:
            window = registry.get(window_id)
            require(window is not None and window["start"] == code, "registered callee")
            row["callee_window"] = window_id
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


def controls(func, body, operands, linked, image, registry):
    counts = {}
    for at in range(len(linked)):
        changed = bytearray(linked)
        changed[at] ^= 1
        reason = rejected(func, body, operands, bytes(changed), image, registry)
        counts[reason] = counts.get(reason, 0) + 1
    n = 4 * len(func["fields"])
    require(counts == {"instruction mismatch": len(linked) - n, "linked operand": n}, "byte controls")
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
    registry = {w["id"]: w for w in load_registry(ROOT)["windows"]}
    require(image.exact_fde(BEGIN_BLOCK[0]) == BEGIN_BLOCK, "begin-block FDE")
    first, second = build("a"), build("b")
    records, rebuilt, offset = [], b"", 0
    for func in FUNCS:
        start, end = func["start"], func["end"]
        require(image.exact_fde(start) == (start, end), "FDE")
        linked = read(image, start, end - start)
        body, operands = first[func["name"]]
        require((body, operands) == second[func["name"]], "second build differs")
        bindings, masks, metrics = bind(func, body, operands, linked, image, registry)
        callers = direct_callers(image, start)
        require(tuple(callers) == func.get("callers", tuple(callers)), "direct callers")
        require("callers" in func or len(callers) == 1 and BEGIN_BLOCK[0] <= callers[0] < BEGIN_BLOCK[1],
                "direct callers")
        counts = controls(func, body, operands, linked, image, registry)
        print(func["name"], hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside", len(masks), "operands,", counts)
        print("  direct call/jmp sites", [hex(c) for c in callers], "two builds agree")
        records.append({"name": func["name"], "start": start, "end": end, "source_offset": offset,
                        "source_body_sha256": digest(body), "target_body_sha256": digest(linked),
                        "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
                        "comparison": metrics, "corruptions_rejected": counts,
                        "direct_callers": [hex(c) for c in callers]})
        rebuilt += body
        offset += len(body)
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "records": records}
    for name, data in (("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", rebuilt.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
