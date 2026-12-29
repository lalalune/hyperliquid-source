# SPDX-License-Identifier: MIT
"""Compare both history map paths against authenticated node #115 data."""

import argparse
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import struct

from build_maps import HERE, PRIOR, digest, json_bytes, require, unwind
from layout_refs import elf

ROOT = 0x2D25620
# Two independent paths. Tuple order is (raw history, linked history).
BRANCHES = {
    "collect": (0x23B34D0, 0x23A9160),
    "queue": (0x24BC480, 0x24BCD50),
    "sort": (0x4F42BF0, 0x4F3AA80),
    "drift": (0x4F735B0, 0x4F81F40),
    "grow": (0x57FDEC0, 0x57FEFC0),
    "reserve": (0x5962770, 0x5962770),
    "finish": (0x5963650, 0x5963650),
    "bulk": (0x1CD5B10, 0x1CD5B10),
    "wrap": (0x24DEE50, 0x24DEE50),
}
HISTORIES = ("raw", "linked")
LINKS = {
    # Upstream users change just the first two call forms studied here.
    "sort": ("collect", (365,), (0x64E57C0, 0x64E5498)),
    "grow": ("queue", (43,), (0x64E5D60, 0x64E5DA0)),
    "drift": ("sort", (159,), None),
    "reserve": ("grow", (13,), (0x64EBE10, 0x64EBE98)),
    "finish": ("reserve", (54,), None),
    "bulk": ("collect", (215,), None),
    "wrap": ("queue", (114, 163), None),
}
# Calls that cross the inspected set. Values are node slot, destination.
SLOTS = {
    "_rjem_malloc": (0x64DF480, 0x6355830),
    "_rjem_mallocx": (0x64DF590, 0x63577F0),
    "_rjem_realloc": (0x64DF588, 0x635A7A0),
    "_rjem_rallocx": (0x64DF580, 0x635A790),
    "_rjem_sdallocx": (0x64DF4A0, 0x635DE30),
    "18handle_alloc_error": (0x64DF490, 0x141E251),
    "12handle_error": (0x64DF498, 0x141E264),
    "9panic_fmt": (0x64DF6B8, 0x1680E80),
    "9panicking5panic": (0x64DF730, 0x1680E60),
    "13unwrap_failed": (0x64DF830, 0x1680C10),
}
OTHER = {
    "spec_from_iter": 0x2347BA0,
    "insertion_sort_shift_left": 0x26D15A0,
    "15bulk_steal_left": 0x1CBE250,
}
MEMORY = {"memmove": 0x64DF568, "memcpy": 0x64DF508}


def addr(key):
    history, role = key.split(".")
    return BRANCHES[role][HISTORIES.index(history)]


def anchors(target, data):
    selector = data["selector"]
    # The selector is unequal in extent. Compare only to the earlier Rust
    # object. Obtain the four independent node placements from its caller
    # instructions and the earlier packet's checked local call sequence.
    previous = json.loads((PRIOR / "layout.json").read_bytes())
    ordinary = previous["ordinary"]
    require(selector["sha256"] == digest(bytes.fromhex(ordinary["body"]))
            == "7e6ad062410cb0215740f73cc05b73a2123f216e9690151163f9f870ecf5a806",
            "ordinary selector digest")
    require(len(selector["relas"]) == 199 and selector["relas"] == [f[:3] for f in ordinary["fields"]],
            "prior field geometry")
    require(len(selector["maps"]) == 4, "selector map count")
    body = target.body(ROOT)
    require(len(body) == 8099, "selector FDE")
    code = {ins.address - ROOT: ins for ins in target.disassemble(ROOT, body)}
    for key, pc in (("raw.collect", 0x36A), ("raw.queue", 0x44F),
                    ("linked.collect", 0x1120), ("linked.queue", 0x11E4)):
        pos, name = selector["maps"][key]
        require(name == data["records"][key]["symbol"], "selected map symbol")
        symbol, = [n for p, t, a, n in ordinary["fields"] if (p, t, a) == (pos, 4, -4)]
        require([pc, 4, -4, symbol] in previous["scheduled"]["fields"], "prior symbol route")
        call = code[pc - 1]
        require(call.mnemonic == "call" and call.size == 5 and call.operands[0].imm == addr(key),
                "selector call destination")


def check_links(data, key, field, dest, target):
    history, role = key.split(".")
    p, kind, _, symbol, _ = field
    for child_role, (parent, offsets, slots) in LINKS.items():
        if role != parent or p not in offsets:
            continue
        child = history + "." + child_role
        require(data["edges"][child] == [key, list(offsets)], "compiler call path")
        label = "raw." + child_role if child_role in ("finish", "wrap") else child
        require(symbol == data["records"][label]["symbol"], "crossed map symbol")
        if slots:
            require(kind == 9 and dest == slots[HISTORIES.index(history)], "map GOT slot")
            dest = target.relative[dest]
        else:
            require(kind == 4, "direct local edge")
        require(dest == addr(child), "map child")
        return child
    return None


def boundary(key, kind, symbol, dest, target, globs, plt):
    if symbol in MEMORY:
        require(kind == 9 and dest == MEMORY[symbol] and globs[dest] == symbol, "memory import")
    elif symbol == "_Unwind_Resume":
        require(kind == 4 and dest == 0x63F0A50 and plt[dest] == symbol, "resume PLT")
    elif "9quicksort17h" in symbol:
        slot, entry = ((0x64EB318, 0x4E6B0B0) if key == "raw.drift" else (0x64EB8D8, 0x4EB8440))
        require(kind == 9 and dest == slot and target.relative[slot] == entry and entry in target.fdes,
                "quicksort slot")
    elif kind == 9:
        pair, = [v for name, v in SLOTS.items() if symbol.endswith(name)]
        require(dest == pair[0] and target.relative[dest] == pair[1] and pair[1] in target.fdes,
                "allocator and panic slots")
    else:
        expected, = [v for name, v in OTHER.items() if name in symbol]
        require(kind == 4 and expected == dest and dest in target.fdes, "outside call")


def data_reference(target, dest, value):
    if "text" in value:
        text = value["text"].encode()
        require(len(text) > 0 and target.read(dest, len(text)) == text, "literal")
    else:
        name, line, column = value["location"]
        path = name.encode()
        require(target.read(dest, 24) == struct.pack("<QQII", 0, len(path), line, column),
                "source coordinates")
        require(target.read(target.relative[dest], len(path)) == path, "source filename")

def compare(target, native, key, row, data, globs, plt):
    start = addr(key)
    code = bytes.fromhex(row["body"])
    linked = target.body(start)
    require(len(code) == len(linked), "function extent")
    frame = native.frame(start)
    actual = {k: frame[k] for k in (*unwind.FIELDS, "sites", "filters")}
    require(json_bytes(row["frame"]) == json_bytes(actual), "full unwind")
    insns = target.disassemble(start, linked)
    decoded = elf.base.operands(insns, start, start + len(linked))
    fields = row["fields"]
    require(list(decoded) == [r[0] for r in fields], "complete field list")
    spans, edges = [], []
    for field in fields:
        pos, kind, add, symbol, value = field
        ins, dest = decoded[pos]
        mode = (4 if ins.size == 5 and ins.mnemonic == "call" else
                2 if ins.mnemonic == "lea" else 9)
        require(kind == mode and add == -4 and code[pos:pos + 4] == bytes(4), "relocation kind")
        require(dest == start + pos + 4 + struct.unpack_from("<i", linked, pos)[0], "PC-relative field")
        spans.append((pos, 4))
        if kind == 2:
            data_reference(target, dest, value)
        else:
            require(value is None, "unexpected data reference")
            path = check_links(data, key, field, dest, target)
            if path:
                edges.append(path)
            else:
                boundary(key, kind, symbol, dest, target, globs, plt)
    require(unwind.same_code(code, spans, linked), "fixed bytes")
    totals = Counter(size=len(code), fields=len(spans), fixed=len(code) - 4 * len(spans),
                     raw=sum(a == b for a, b in zip(code, linked, strict=True)),
                     sites=len(frame["sites"] or []))
    return totals, edges


def controls(data):
    for key in data["selector"]["maps"]:
        record = data["records"][key]
        body = bytes.fromhex(record["body"])
        for omitted in ("push", "tree"):
            n, sha, pos, kind = data["controls"][omitted][key]
            wrong = key.endswith(".queue" if omitted == "push" else ".collect")
            require(n == len(body) - wrong and (digest(body) != sha) == wrong, "selective source control")
            require((pos, kind) == ((43 if key.endswith(".queue") else 365) - wrong, 4 if wrong else 9),
                    "selective call form")
    length, _, symbols = data["controls"]["resize"]
    require(length == 349 and "memcpy" in symbols and "_rjem_realloc" not in symbols,
            "default allocator resizing control")


def adjacent(data, target):
    # These reached definitions are boundaries. No field transfer across
    # unequal extents, no byte credit for side experiments.
    expected = {}
    for history in HISTORIES:
        for role, positions, sizes, dest in (
            ("collect", (45,), (450, 711), 0x2347BA0),
            ("collect", (325,), (191, 191), 0x26D15A0),
            ("bulk", (1541,), (827, 827), 0x1CBE250),
            ("drift", (373, 1145, 1263, 1688), (1382, 1366),
             0x4E6B0B0 if history == "raw" else 0x4EB8440),
        ):
            key = history + "." + role
            for pos in positions:
                symbol, = [f[3] for f in data["records"][key]["fields"] if f[0] == pos]
                expected[f"{key}:{pos}"] = [symbol, sizes[0]]
            require(len(target.body(dest)) == sizes[1], "external callee extent")
    require({key: row[:2] for key, row in data["adjacent"].items()} == expected, "external symbols")


def audit(data, target, native):
    anchors(target, data)
    controls(data)
    adjacent(data, target)
    rows = data["records"]
    wanted = {h + "." + k for h in HISTORIES for k in BRANCHES
              if h == "raw" or k not in ("finish", "wrap")}
    require(set(rows) == wanted and len(data["edges"]) == 14, "selected records")
    require(len({r["symbol"] for r in rows.values()}) == len(rows), "distinct definitions")
    globs, plt = elf.base.globs(target), elf.imports(target)
    seen, destinations, primary, total = {}, set(), Counter(), Counter()
    for key, row in sorted(rows.items()):
        entry = addr(key)
        local = key.split(".")[1] in ("collect", "queue", "wrap", "bulk")
        require(row["unit"] == ("end_root" if local else "libfront"), "crate identity")
        totals, edges = compare(target, native, key, row, data, globs, plt)
        destinations.update(edges)
        if key.endswith((".collect", ".queue")):
            primary += totals
        if entry in seen:
            require(totals == seen[entry], "different statistics at a folded address")
            continue
        total += totals
        seen[entry] = totals
    require(destinations == set(data["edges"]), "missing edges")
    require(primary == Counter(size=1360, raw=1246, fixed=1240, fields=30, sites=8), "map totals")
    require(len(seen) == 14 and total == Counter(size=8444, raw=8082, fixed=8052, fields=98, sites=22),
            "connected totals")
    return seen


def negative_checks(data, target, native):
    globs, plt = elf.base.globs(target), elf.imports(target)
    changed = 0
    for key in sorted(data["selector"]["maps"]):
        row = data["records"][key]
        body, linked = bytearray.fromhex(row["body"]), target.body(addr(key))
        spans = [(f[0], 4) for f in row["fields"]]
        masked = {p + j for p, _ in spans for j in range(4)}
        for pos in range(len(body)):
            if pos not in masked:
                body[pos] ^= 1
                require(not unwind.same_code(body, spans, linked), "undetected fixed-byte change")
                body[pos] ^= 1
                changed += 1
        peer = key.replace("raw.", "linked.") if key.startswith("raw.") else key.replace("linked.", "raw.")
        offset = 43 if key.endswith(".queue") else 365
        altered = deepcopy(row)
        selected, = [f for f in altered["fields"] if f[0] == offset]
        other, = [f for f in data["records"][peer]["fields"] if f[0] == offset]
        selected[3] = other[3]
        try:
            compare(target, native, key, altered, data, globs, plt)
        except ValueError as error:
            require(str(error) == "crossed map symbol", "wrong failure")
        else:
            raise ValueError("accepted crossed references")
    require(changed == 1240, "control count")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fresh", type=Path, help="also compare fresh compiler records")
    opts = parser.parse_args()
    packed = (HERE / "compiler.json").read_bytes()
    if opts.fresh:
        require(opts.fresh.read_bytes() == packed, "fresh compiler records")
    target = elf.Target()
    native = unwind.Image(target.data, unwind.TARGET_NAMES)
    data = json.loads(packed)
    seen = audit(data, target, native)
    print("node #115", digest(target.data))
    for start, totals in sorted(seen.items()):
        print(hex(start), totals["size"], "bytes,", totals["fields"], "fields,", totals["raw"], "raw")
    negative_checks(data, target, native)
    print("4 map helpers, 1246/1360 raw, 1240/1240 fixed")
    print("14 distinct starts including the four helpers, 8082/8444 raw, 8052/8052 fixed")
    print("98 fields, 22 LSDA sites. All frames and data references checked.")
    print("Rejected 1240 fixed-byte flips and 4 crossed symbols. Three build controls recorded.")


if __name__ == "__main__":
    main()
