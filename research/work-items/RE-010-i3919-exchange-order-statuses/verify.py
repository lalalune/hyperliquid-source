"""RE-010. Rebuild the exchange order and cancel response payload serializers: OrderData and CancelData
(one field, statuses) through serde_json (0x518a360, 0x518a710) and CancelStatus through rmp-serde
(0x518a440); compare them with node 115.

Every relocation operand is bound to its linked destination: callees by address (GOT slots by
their RELATIVE value), string data by address and content. Each probe symbol maps to one linked
destination. The direct call sites are pinned.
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
WORK = ROOT / "work/exchange115/order-statuses"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, load_registry, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT = 9
RECORDS = dict(
    order_data_json=dict(start=0x518A360, size=214, symbol="ostat..OrderData$GT$9serialize", callers=[0x508640A]),
    cancel_data_json=dict(start=0x518A710, size=214, symbol="ostat..CancelData$GT$9serialize", callers=[0x5088CAA]),
    cancel_status_rmp=dict(start=0x518A440, size=484, symbol="ostat..CancelStatus$GT$9serialize",
                           callers=[0x52A7E5B, 0x52B2AF8, 0x52B2B29, 0x52B2C2D, 0x52B2C5B]),
)
TABLE = json.loads((HERE / "operands.json").read_text(encoding="utf-8"))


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
    for path in sorted((out / "release/deps").glob("ostat.*.rcgu.o")):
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


def dynamic_symbols(image):
    if getattr(image, "glob_dat", None) is None:
        dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
        found = {}
        for slot, kind, _, index in image.relocations():
            if kind == 6:
                at = dynstr["offset"] + struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * index)[0]
                found[slot] = "sym:" + bytes(image.blob[at:image.blob.index(bytes(1), at)]).decode()
        image.glob_dat = found
    return image.glob_dat


def destinations(start, operands, linked, image):
    rows = []
    for off, kind, addend, symbol in operands:
        require(addend == -4, "relocation")
        dest = start + off + 4 + struct.unpack_from("<i", linked, off)[0]
        value = image.relative().get(dest) if kind == GOT else dest
        if kind == GOT and value is None:
            value = dynamic_symbols(image).get(dest)
        rows.append([off, kind, symbol, hex(dest), hex(value) if isinstance(value, int) else value])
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
        window = registry.get(int(value, 16)) if value.startswith("0x") else None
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


def lea_strings(image, start, size):
    """Targets of rip-relative lea in one FDE, with the direct call targets."""
    body = read(image, start, size)
    calls, leas = set(), set()
    for at in range(len(body) - 6):
        if body[at] == 0xE8:
            calls.add(start + at + 5 + struct.unpack_from("<i", body, at + 1)[0])
        if body[at] in (0x48, 0x4C) and body[at + 1] == 0x8D and body[at + 2] & 0xC7 == 0x05:
            leas.add(start + at + 7 + struct.unpack_from("<i", body, at + 3)[0])
    return calls, leas


ELEMENTS = dict(
    order_data_json=(0x5094FE0, 0x51899C0, b"filledtotalSzavgPx"),
    cancel_data_json=(0x507B950, 0x51837D0, b"successstatus"),
)


def element_check(image, name):
    """The statuses map entry calls the element serializer whose field names say which payload it is."""
    if name not in ELEMENTS:
        return None
    entry, element, key = ELEMENTS[name]
    start, end = image.fde(entry)
    calls, _ = lea_strings(image, start, end - start)
    require(element in calls, "element serializer")
    start, end = image.fde(element)
    _, leas = lea_strings(image, start, end - start)
    require(any(read(image, t, len(key)) == key for t in leas), "element strings")
    return "entry %#x calls %#x, which loads %r" % (entry, element, key.decode())

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image(expected=TARGET)
    relative = image.relative()
    image.relative = lambda: relative
    windows = load_registry(ROOT)["windows"]
    registry = {w["start"]: w["id"] for w in windows if w["target"] == "node115"}
    first, second = build("a"), build("b")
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
            covering = [w for w in windows if w["target"] == "node115" and w["start"] <= site < w["end"]]
            fde = image.fde(site)
            owners.append(covering[0]["id"] if covering else "unregistered FDE %#x" % fde[0])
        require(all(o.startswith("unregistered") or o.startswith("node115") for o in owners), "callers")
        counts = controls(name, body, operands, linked, image, registry)
        print(hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside", len(masks), "operands,", counts)
        print("  call sites", [hex(c) for c in found], "in", owners)
        note = element_check(image, name)
        if note:
            print("  ", note)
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
            (HERE / name).write_text(data + "\n", encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
