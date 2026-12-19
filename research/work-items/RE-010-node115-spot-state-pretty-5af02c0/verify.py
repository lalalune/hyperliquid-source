"""RE-010. Rebuild the second spot state struct serializer (meta .. soh, 14 fields, serde_json
PrettyFormatter) at 0x5af02c0, reached from two registered exchange windows; compare it with node #115.

Every relocation operand is bound to its linked destination: callees by address (GOT slots by
their RELATIVE value), field keys by the linked key bytes, panic data by address. Each probe
symbol maps to one linked destination. Every direct call site is pinned.
"""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/spot-state-pretty-5af02c0"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, load_registry, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT = 9
RECORDS = {
    "spot_state_pretty": {"start": 0x5AF02C0, "size": 889, "symbol": "zz_main", "callers": [0x55E95A5, 0x55E9A35]},
}
KEYS = ["meta", "user_states", "daily_exchange_scaled_and_raw_vlms", "token_to_genesis", "token_to_max_supply",
        "token_fees_collected", "spot_dusting_opted_out_users"]
TABLE = json.loads((HERE / "operands.json").read_text()) if (HERE / "operands.json").exists() else {}


def norm(symbol):
    if "anon." in symbol:
        return "anon"
    return re.sub(r"17h[0-9a-f]{16}E.*$", "", symbol)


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
    found = {k: [] for k in RECORDS}
    for path in sorted((out / "release/deps").glob("exch_ctx.*.rcgu.o")):
        if path.name.endswith(".rcgu.o.rcgu.o"):
            continue
        obj = path.read_bytes()
        for symbols, body, _ in object_functions(obj):
            for key, spec in RECORDS.items():
                if spec["symbol"] in symbols[0] and len(body) == spec["size"]:
                    found[key].append((body, operands_of(obj, symbols[0])))
    for key in RECORDS:
        require(len(found[key]) == 1, "expected one rebuilt " + key)
    return {k: v[0] for k, v in found.items()}


def read(image, address, size):
    at = image.offset(address)
    return bytes(image.blob[at:at + size])


def destinations(start, operands, linked, image):
    rows = []
    for off, kind, addend, symbol in operands:
        require(addend == -4, "relocation")
        dest = start + off + 4 + struct.unpack_from("<i", linked, off)[0]
        value = image.relative().get(dest) if kind == GOT else dest
        rows.append([off, kind, symbol, hex(dest), hex(value) if value is not None else None])
    return rows


def bind(name, body, operands, linked, image, registry):
    spec = RECORDS[name]
    start = spec["start"]
    require(len(body) == len(linked) == spec["size"], "extent")
    expected = TABLE[name]
    require([op[0] for op in operands] == [row["offset"] for row in expected], "relocation offsets")
    rows = destinations(start, operands, linked, image)
    bindings, masks, seen = [], [], {}
    for (off, kind, symbol, dest, value), want in zip(rows, expected):
        require(kind == want["kind"], "relocation")
        require(dest == want["address"] and value == want["value"], "linked operand")
        if "key" in want:
            key = want["key"].encode()
            require(read(image, int(dest, 16), len(key)) == key, "linked operand")
        require(norm(symbol) == want["symbol"], "source symbol")
        if norm(symbol) != "anon":
            require(seen.setdefault(symbol, value) == value, "symbol destination")
        row = {"offset": off, "kind": kind, "symbol": norm(symbol), "address": dest}
        if kind == GOT:
            row["slot_value"] = value
        if "key" in want:
            row["key"] = want["key"]
        window = registry.get(int(value, 16))
        if window is not None:
            row["callee_window"] = window
        bindings.append(row)
        masks.append({"offset": off, "kind": kind, "addend": -4, "width": 4})
    require(len(set(seen.values())) == len(seen), "symbol destination")
    metrics = compare(body, linked, masks)
    require(metrics["relocation_qualified"], "instruction mismatch")
    return bindings, masks, metrics


def rejected(*args):
    try:
        bind(*args)
    except ValueError as error:
        return str(error)
    raise ValueError("accepted corruption")


def controls(name, body, operands, linked, image, registry):
    counts = {}
    for at in range(len(linked)):
        changed = bytearray(linked)
        changed[at] ^= 1
        reason = rejected(name, body, operands, bytes(changed), image, registry)
        counts[reason] = counts.get(reason, 0) + 1
    n = 4 * len(operands)
    require(counts == {"instruction mismatch": len(linked) - n, "linked operand": n}, "byte controls")
    for i in range(len(operands)):
        renamed = [*operands]
        renamed[i] = (*operands[i][:3], "other")
        reason = rejected(name, body, renamed, linked, image, registry)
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
    parser.add_argument("--table", action="store_true", help="write operands.json from the linked destinations")
    args = parser.parse_args()
    image = load_image(expected=TARGET)
    relative = image.relative()
    image.relative = lambda: relative
    windows = load_registry(ROOT)["windows"]
    registry = {w["start"]: w["id"] for w in windows if w["target"] == "node115"}
    exchange = [w for w in windows if w["component"] == "exchange" and w["target"] == "node115"]
    first, second = build("a"), build("b")
    if args.table:
        table = {}
        for name, spec in RECORDS.items():
            body, operands = first[name]
            linked = read(image, spec["start"], spec["size"])
            rows = []
            for off, kind, symbol, dest, value in destinations(spec["start"], operands, linked, image):
                row = {"offset": off, "kind": kind, "symbol": norm(symbol), "address": dest, "value": value}
                hits = [k for k in KEYS if read(image, int(dest, 16), len(k)) == k.encode()]
                if norm(symbol) == "anon" and len(hits) == 1:
                    row["key"] = hits[0]
                rows.append(row)
            table[name] = rows
        (HERE / "operands.json").write_text(json.dumps(table, indent=1) + "\n")
        return
    require(first == second, "second build differs")
    records, code = [], b""
    for name, spec in RECORDS.items():
        body, operands = first[name]
        start = spec["start"]
        require(image.exact_fde(start) == (start, start + spec["size"]), "FDE")
        linked = read(image, start, spec["size"])
        bindings, masks, metrics = bind(name, body, operands, linked, image, registry)
        found = direct_callers(image, start)
        require(found == spec["callers"], "direct callers")
        owners = []
        for site in found:
            owner = [w["id"] for w in exchange if w["start"] <= site < w["end"]
                     and w["start"] not in [r["start"] for r in RECORDS.values()]]
            inside = [r for r in RECORDS.values() if r["start"] <= site < r["start"] + r["size"]]
            require(len(owner) + len(inside) == 1, "caller outside exchange")
            owners.append(owner[0] if owner else "this packet: %#x" % inside[0]["start"])
        counts = controls(name, body, operands, linked, image, registry)
        print(hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside", len(masks), "operands,", counts)
        print("  call sites", [hex(c) for c in found], "in", owners)
        records.append({"name": name, "start": start, "end": start + spec["size"], "source_offset": len(code),
                        "source_body_sha256": digest(body), "target_body_sha256": digest(linked),
                        "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
                        "comparison": metrics, "corruptions_rejected": counts,
                        "direct_callers": [hex(c) for c in found], "caller_windows": owners})
        code += body
    print("two builds agree;", len(records), "records,", sum(r["end"] - r["start"] for r in records), "bytes")
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "records": records}
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", code.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
