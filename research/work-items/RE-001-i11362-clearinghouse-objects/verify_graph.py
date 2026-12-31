# SPDX-License-Identifier: MIT
"""Check the clearinghouse direct calls and follow exact child sections recursively."""

import argparse
from collections import Counter, deque
import json
from pathlib import Path
import struct

from build import HERE, check, sha
from sections import RESUME, ROOT_SYMBOL, encode, trim
import unwind_compare_115 as unwind
import x86_115 as x

PARENT = 0x5B45E30
UNWIND = 0x63F0A50
GOT = {
    "_rjem_malloc": (0x64DF480, 0x6355830),
    "_rjem_mallocx": (0x64DF590, 0x63577F0),
    "_rjem_rallocx": (0x64DF580, 0x635A790),
    "_rjem_realloc": (0x64DF588, 0x635A7A0),
    "_rjem_sdallocx": (0x64DF4A0, 0x635DE30),
    "alloc::raw_vec::handle_error": (0x64DF498, 0x141E264),
    "alloc::alloc::handle_alloc_error": (0x64DF490, 0x141E251),
    "core::option::unwrap_failed": (0x64DF830, 0x1680C10),
    "core::panicking::panic_in_cleanup": (0x64DF4C0, 0x1680CAB),
    "core::panicking::panic_const::panic_const_add_overflow": (0x64DF520, 0x1681DA0),
    "core::panicking::panic": (0x64DF730, 0x1680E60),
}
IMPORTS = {"memcpy": 0x64DF508, "memmove": 0x64DF568}


def verify_graph(blob, records):
    check(records[0]["symbol"] == ROOT_SYMBOL, "entry")
    ids = {item["symbol"]: i for i, item in enumerate(records)}
    check(len(ids) == len(records) == 191, "section set")
    pos = 0
    order = {0: None}
    for i, item in enumerate(records):
        length = item["length"]
        check(length == item["frame"]["range"] and length > 0, "length")
        check(item["offset"] == pos and i in order, "order or detached section")
        code = blob[pos:pos + length]
        check(len(code) == length and sha(code) == item["sha256"], "section digest")
        pos += length
        end = 0
        for field in item["fields"]:
            p, k = field["offset"], field["type"]
            check(end <= p <= length - 4 and field["width"] == 4 and k in (2, 4, 9), "field")
            check(field["addend"] == field.get("table", 0) - 4 and code[p:p + 4] == bytes(4), "RELA")
            if k == 4 and field["symbol"] != RESUME:
                order[ids[field["symbol"]]] = None
            end = p + 4
    check(len(blob) == pos and list(order) == list(range(len(records))), "closure")
    return ids


def value(code, pc, off):
    return pc + off + 4 + struct.unpack_from("<i", code, off)[0]


def symbol_at(image, slot, section, kind):
    s = image.named[section]
    entries = (struct.unpack_from("<QQq", image.blob, i)
               for i in range(s["offset"], s["offset"] + s["size"], 24))
    (info, add), = [(v, a) for p, v, a in entries if p == slot]
    check(info & 0xFFFFFFFF == kind and not add, "import relocation")
    offset = image.named[".dynsym"]["offset"] + 24 * (info >> 32)
    name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, offset)[0]
    return image.blob[name:name + 32].split(b"\0")[0].decode()


def check_imports(image):
    for name, addr in IMPORTS.items():
        check(symbol_at(image, addr, ".rela.dyn", 6) == name, "libc symbol")
    off = image.offset(UNWIND)
    stub = image.blob[off:off + 6]
    check(stub[:2] == b"\xff\x25" and value(stub, UNWIND, 2) == 0x64EE178, "resume stub")
    check(symbol_at(image, 0x64EE178, ".rela.plt", 7) == RESUME, "resume symbol")
    for key, (slot, addr) in GOT.items():
        check(image.relative()[slot] == addr and image.exact_fde(addr)[0] == addr, key)


def payload(image, dest, field):
    if "table" in field:
        start = dest - field["table"]
        at = image.offset(start)
        check(start == 0x649D610 and field["table"] in (0, 16) and image.blob[at:at + 32] == bytes(32),
              "empty table")
        pos = image.offset(image.relative()[start])
        check(image.blob[pos:pos + 16] == b"\xff" * 16, "empty group")
    elif "location" in field:
        name, line, col = image.location(dest, image.relative())
        check([trim(name), line, col] == field["location"], "source position")
    else:
        raw = bytes.fromhex(field["literal"])
        off = image.offset(dest)
        check(raw and image.blob[off:off + len(raw)] == raw, "diagnostic text")


def follow(image, code, pc, fields):
    # The caller passed both the fixed byte and frame comparisons.
    insns = {r.next - pc - 4: r for r in x.decode_range(image, *image.exact_fde(pc))}
    edges = []
    for f in fields:
        off = f["offset"]
        row = insns[off]
        dest = value(code, pc, off)
        if f["type"] == 4:
            check(row.size == 5 and row.op in ("call", "jmp") and row.target == dest, "direct call or tail")
            if f["symbol"] == RESUME:
                check(dest == UNWIND, "unwind")
            else:
                image.exact_fde(dest)
                edges.append((f["symbol"], dest))
        else:
            check(row.rip_at == row.size - 4, "RIP-relative displacement")
            if f["type"] == 9:
                key = f["symbol"]
                slot = IMPORTS[key] if key in IMPORTS else GOT[key][0]
                check(row.op in ("calli", "jmpi", "mov") and dest == slot, "GOT slot")
            else:
                check(row.op == ("movx" if "table" in f else "lea"), "data load")
                payload(image, dest, f)
    return edges


def compare(code, target, fields):
    check(len(code) == len(target), "unaligned extent")
    mask = {f["offset"] + i for f in fields for i in range(4)}
    check(len(mask) == 4 * len(fields) and all(not code[j] for j in mask), "filled or repeated field")
    diff = [i for i, (a, b) in enumerate(zip(code, target, strict=True)) if a != b]
    return len(code) - len(diff), [i for i in diff if i not in mask]


def frame_delta(frame, node):
    # Compare every object key, including raw LSDA and CFA. The object
    # has no final virtual address. Check linked placement separately.
    expected = json.loads(encode(node))
    for name in ("fde", "cie_va", "lsda_va"):
        del expected[name]
    expected["start"] = None
    check(set(expected) == set(frame), "frame keys")
    return sorted(k for k in frame if frame[k] != expected[k])


def measure(image, index, records, code):
    ids = verify_graph(code, records)
    check_imports(image)
    start, end = image.exact_fde(PARENT)
    check((start, end) == (PARENT, 0x5B4864F), "parent range")
    target = index.body(start, end - start)
    check(sha(target) == "6ce0fc71abca39620e6a2de6a021d605bef27c890268141ba7063415b7dd67a5", "parent")
    node = x.decode_range(image, start, end)
    root = records[0]
    check(root["length"] == 9996 and len(root["fields"]) == 168 and len(root["frame"]["sites"]) == 83,
          "unmatched compiler parent")
    entries = [q for q in node if q.op == "call"]
    calls = [f for f in root["fields"] if f["type"] == 4]
    check(len(node) == 1756 and len(entries) == len(calls) == 85, "parent direct calls")
    # The parent fails the length comparison. Its ordered calls propose pairs
    # only. Every proposed pair must stand on its own.
    edges = []
    for q, f in zip(entries, calls, strict=True):
        off = f["offset"]
        check(code[off - 1] == 0xE8, "object call")
        if f["symbol"] == RESUME:
            check(q.target == UNWIND, "resume order")
            continue
        image.exact_fde(q.target)
        edges.append([off - 1, q.va, ids[f["symbol"]], q.target])
    check(len(edges) == 84, "local references")
    queued = deque((i, addr, 1) for _, _, i, addr in edges)
    pairs = {}
    matched = {}
    states = {}
    while queued:
        i, addr, depth = queued.popleft()
        if (i, addr) in pairs:
            continue
        r = records[i]
        begin, stop = image.exact_fde(addr)
        size = stop - begin
        raw = index.body(begin, size)
        row = dict(section=i, address=addr, depth=depth, length=size, target_sha256=sha(raw))
        pairs[i, addr] = row
        if r["length"] != size:
            status = "extent"
        else:
            local = code[r["offset"]:r["offset"] + size]
            equal, different = compare(local, raw, r["fields"])
            frame = index.frame(addr)
            check(frame["start"] == addr and frame["range"] == size, "linked frame")
            delta = frame_delta(r["frame"], frame)
            row.update(raw=equal, fixed_differences=different, frame_differences=delta,
                       fde=frame["fde"], cie=frame["cie_va"], lsda=frame["lsda_va"])
            if different:
                status = "code"
            elif delta:
                status = "unwind"
            else:
                status = "match"
                result = (size, equal, size - 4 * len(r["fields"]), len(frame["sites"] or []))
                check(matched.setdefault(addr, result) == result, "inconsistent shared body")
                children = follow(image, raw, addr, r["fields"])
                row["children"] = [[ids[key], to] for key, to in children]
                queued.extend((ids[key], to, depth + 1) for key, to in children)
        row["status"] = status
        check(states.setdefault(addr, status) == status, "conflicting comparisons")

    site_matches = sum(t in matched for _, _, _, t in edges)
    direct_bodies = {t for _, _, _, t in edges if t in matched}
    direct_symbols = {i for _, _, i, t in edges if t in matched}
    check((site_matches, len(direct_bodies), len(direct_symbols)) == (77, 58, 61), "direct children")
    check(sum(matched[t][0] for t in direct_bodies) == 36095, "direct bytes")
    check(Counter(states.values()) == {"match": 103, "code": 18, "unwind": 2, "extent": 25},
          "distinct results")
    totals = list(map(sum, zip(*matched.values(), strict=True)))
    check(totals == [50285, 46383, 45981, 471], "byte and call-site totals")
    check(len(pairs) == 169 and len({i for i, _ in pairs}) == 167, "paired object sections")
    return dict(target=x.SHA256, parent=PARENT, node_bytes=len(target), compiler_bytes=root["length"],
                direct_calls=edges, findings=list(pairs.values()), totals=totals)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, help="save a new report outside the packet")
    args = parser.parse_args()
    raw = (HERE / "objects.bin").read_bytes()
    meta = (HERE / "objects.json").read_bytes()
    image = x.load_image()
    index = unwind.Image(image.blob, unwind.TARGET_NAMES)
    report = measure(image, index, json.loads(meta), raw)
    report.update(objects=sha(raw), metadata=sha(meta), controls=sha((HERE / "controls.json").read_bytes()))
    expected = encode(report)
    if args.record:
        check(not args.record.resolve().is_relative_to(HERE), "record outside packet")
        with args.record.open("xb") as out:
            out.write(expected)
    else:
        check((HERE / "comparison.json").read_bytes() == expected, "saved graph differs")
    print("parent 9996 vs 10271, unmatched")
    print("77/84 direct calls reach matched sections, 61 compiler symbols, 58 distinct FDEs")
    print("recursive graph: 103 matched, 25 extent, 18 fixed byte and 2 frame disagreements")
    print("50285 bytes, 46383 raw equal, 45981/45981 fixed equal, 471 unwind sites")
    print("graph", sha(expected))


if __name__ == "__main__":
    main()
