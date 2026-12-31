"""RE-010 #3912: data and vtables referenced by the action-wire functions of node #115.

Input functions are the counted rows (sets A, B, M, C) of RE-010-node115-action-wire-function-inventory/inventory.tsv
at main 4b32d74e34, copied to functions.tsv here, so later inventory or registry changes do not move this result. Script of
RE-009-node115-abci-data-inventory (itself from RE-006-i3915-orderbook-data-inventory) with the input changed.
The capture is read as data only.
"""
import argparse
import bisect
import collections
import csv
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-001-node115-fde-component-ownership"))
import ownership  # noqa: E402

FUNCTIONS = HERE / "functions.tsv"
COUNTED = {"A", "B", "M", "C"}
COLUMNS = ["address", "section", "kind", "size", "align", "drop", "methods", "functions"]


def functions():
    with FUNCTIONS.open() as stream:
        return {int(r["start_va"], 16) for r in csv.DictReader(stream, delimiter="\t") if r["set"] in COUNTED}


def vtable(data, offset, relative, starts, address, stop):
    """(size, align, drop, methods) when the words at address form a Rust vtable, else None."""
    drop = relative.get(address)
    size, align = struct.unpack_from("<QQ", data, offset + 8)
    if address + 8 in relative or address + 16 in relative:
        return None
    if drop is None and struct.unpack_from("<Q", data, offset)[0]:
        return None
    if drop is not None and drop not in starts:
        return None
    if align not in (1, 2, 4, 8, 16, 32, 64) or size % align or size > 1 << 20:
        return None
    methods, slot = [], address + 24
    while slot < stop and relative.get(slot) in starts:
        methods.append(relative[slot])
        slot += 8
        if slot + 16 in relative or len(methods) == 32:
            continue
        a, b = struct.unpack_from("<QQ", data, offset + slot - address + 8)
        if b in (1, 2, 4, 8, 16, 32, 64) and a % b == 0 and slot + 24 in relative and slot + 8 not in relative:
            break
    return (size, align, drop, methods) if methods else None


def build():
    image, fdes, rows = ownership.graph(4)
    starts = {s for s, _ in fdes}
    locations = image.locations()
    mine = functions()
    if not mine <= starts:
        raise ValueError("input is not an FDE start")
    refs = collections.defaultdict(set)
    for start, _, _, data_refs, _ in rows:
        if start in mine:
            for address in data_refs:
                refs[address].add(start)
    bounds = sorted((base, base + size, name) for name, (base, _, size) in image.sections.items() if base)
    lows = [b[0] for b in bounds]
    anchors = sorted(refs)
    table = []
    for address in anchors:
        low, high, section = bounds[bisect.bisect_right(lows, address) - 1]
        if not low <= address < high:
            raise ValueError(f"unmapped reference {address:#x}")
        kind, size, align, drop, methods = "constant", "-", "-", "-", "-"
        if address in locations:
            kind = "location"
        elif section == ".data.rel.ro":
            following = bisect.bisect_right(anchors, address)
            stop = min(high, anchors[following] if following < len(anchors) else high)
            found = vtable(image.data, image.offset(address), image.relative, starts, address, stop)
            if found:
                kind, (size, align, dropped, slots) = "vtable", found
                drop = hex(dropped) if dropped else "0"
                methods = ",".join(hex(m) for m in slots)
            else:
                kind = "pointer-table" if any(address + 8 * i in image.relative for i in range(3)) else "other"
        elif section != ".rodata":
            kind = "other"
        table.append([hex(address), section, kind, str(size), str(align), drop, methods, str(len(refs[address]))])
    kinds = collections.Counter(f"{r[1]} {r[2]}" for r in table)
    tables = [r for r in table if r[2] == "vtable"]
    slots = {int(m, 16) for r in tables for m in r[6].split(",")}
    drops = {int(r[5], 16) for r in tables if r[5] != "0"}
    records = {"target_sha256": ownership.SHA, "functions": len(mine), "addresses": len(table),
               "kinds": dict(sorted(kinds.items())),
               "vtable_methods": len(slots), "vtable_methods_in_inventory": len(slots & mine),
               "vtable_drops": len(drops)}
    return table, records


def render(table):
    return "\n".join("\t".join(r) for r in [COLUMNS, *table]) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    table, records = build()
    outputs = {"data.tsv": render(table), "records.json": json.dumps(records, indent=1, sort_keys=True) + "\n"}
    for name, text in outputs.items():
        if args.write:
            (HERE / name).write_text(text)
        if (HERE / name).read_text() != text:
            raise ValueError(name + " differs from the capture")
    for k, v in records.items():
        print(k, v)
    print("data.tsv", hashlib.sha256(outputs["data.tsv"].encode()).hexdigest())


if __name__ == "__main__":
    main()
