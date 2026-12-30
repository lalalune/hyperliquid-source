#!/usr/bin/env python3
"""Compare rustc output with the four #115 L4 order producers. Static; runs no node code."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "research/work-items/RE-002-node115-std-census")]
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCES = ["harness/Cargo.lock", "harness/Cargo.toml", *(
    f"harness/{name}" for crate, source in (("mybin", "main"), ("myerr", "lib"), ("mylib", "lib"))
    for name in (f"{crate}/Cargo.toml", f"{crate}/src/{source}.rs"))]
BUILD = ["cargo", "+1.95.0", "rustc", "-p", "mybin", "--bin", "mybin", "--release",
         "--offline", "--locked", "--", "-C", "save-temps"]
SYMBOL = "5mylib6orders11save_ordersE"
LOCATIONS = {0x642CD18: ("info_server/src/save_l4_snapshots.rs", 51, 45),
             0x642CD30: ("info_server/src/save_l4_snapshots.rs", 51, 80)}
MALLOC, DEALLOC, ALLOC_ERROR, ABORT, UNWIND = 0x64DF480, 0x64DF4A0, 0x64DF490, 0x64DF4C0, 0x63F0A50
PANIC_PAIR, PANIC_ROWS = sorted(LOCATIONS, reverse=True)
COLLECT, DROP_CORE, DROP_ORDERS, DROP_ERROR = 0x23446C0, 0x230AF10, 0x2314E30, 0x2308120
# Market: list offset in the state, then name, book and lookup callees.
FIRST = (0x7C8, 0x2C6F0B0, 0x2C6ECB0, 0x2C6FA00)
SECOND = (0x1338, 0x2C6EED0, 0x2C6EDC0, 0x2C6FDB0)
# Row: type in the rebuilt symbols, then rows, insert, the two writers and the destructors of
# a book, the deque, the map iterator, both sides, one row list and the whole container.
BODY = ("Body", 0x22B6070, 0x2DC2A60, 0x26A5F70, 0x26A5100, 0x22F9A90, 0x25006C0, 0x2480B30,
        0x2301BB0, 0x22FD4F0, 0x2303F90)
CORE = ("Core", 0x22B6220, 0x2DC31B0, 0x26A5890, 0x26A6650, 0x22FA360, 0x24FF0B0, 0x24832E0,
        0x2302020, 0x22FD800, 0x2304300)
TARGETS = [(0x22B6490, 0x22B6CC3, FIRST, BODY), (0x22B6CD0, 0x22B7503, SECOND, CORE),
           (0x22B7510, 0x22B7D43, FIRST, CORE), (0x22B7D50, 0x22B8583, SECOND, BODY)]


def _strict_object_pairs_217_2304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def destinations(market, row):
    """Linked destination of every relocation, in field order."""
    _, name, book, lookup = market
    _, rows, insert, write_pair, write_rows, book_drop, deque, iterator, sides, list_, all_ = row
    return [COLLECT, name, book, rows, rows, rows, insert, book_drop, DROP_CORE, DEALLOC, DEALLOC,
            PANIC_PAIR, write_pair, lookup, MALLOC, DEALLOC, PANIC_ROWS, write_rows, deque, DEALLOC,
            DROP_ERROR, DROP_ERROR, DEALLOC, iterator, ALLOC_ERROR, DEALLOC, UNWIND, sides,
            DROP_ORDERS, list_, ABORT, DROP_ORDERS, DEALLOC, UNWIND, DROP_CORE, DEALLOC, DEALLOC,
            all_, UNWIND, ABORT, ABORT]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.data = (ROOT / NODE).read_bytes()
        require(sha(self.data) == SHA, "target digest")
        self.sections = sections(self.data)
        self.fdes = {r["start"]: r["end"] for r in eh_frame_records(self.data)[1]}

    def read(self, va, size):
        row = next(s for s in self.sections if s["address"] and s["address"] <= va < s["address"] + s["size"])
        offset = row["offset"] + va - row["address"]
        return self.data[offset:offset + size]

    def locations(self):
        rela = next(s for s in self.sections if s["name"] == ".rela.dyn")
        found = {}
        for slot, _, addend in struct.iter_unpack(
                "<QQq", self.data[rela["offset"]:rela["offset"] + rela["size"]]):
            if slot in LOCATIONS:
                size, line, column = struct.unpack("<QII", self.read(slot + 8, 16))
                found[slot] = (self.read(addend, size).decode(), line, column)
        return found


def relocation_symbols(raw, symbol):
    """Symbol of each relocation in one function section, in field order.

    Hashes are removed; instantiations that differ only by hash get `#2`, `#3`, ...
    """
    shoff, = struct.unpack_from("<Q", raw, 40)
    count, = struct.unpack_from("<H", raw, 60)
    headers = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + 64 * i) for i in range(count)]
    table = next(h for h in headers if h[1] == 2)
    shstr, strings = headers[struct.unpack_from("<H", raw, 62)[0]][4], headers[table[6]][4]

    def text(at):
        return raw[at:raw.index(b"\0", at)].decode()

    symbols = [struct.unpack_from("<IBBHQQ", raw, at) for at in range(table[4], table[4] + table[5], 24)]

    def name(row):
        return text(strings + row[0]) if row[0] else text(shstr + headers[row[3]][0])

    section = next(s[3] for s in symbols if s[0] and text(strings + s[0]) == symbol)
    rela = next(h for h in headers if h[1] == 4 and h[7] == section)
    rows = [struct.unpack_from("<QQq", raw, at) for at in range(rela[4], rela[4] + rela[5], 24)]
    seen, result = {}, []
    for full in (name(symbols[info >> 32]) for _, info, _ in sorted(rows)):
        plain = re.sub(r"17h[0-9a-f]{16}E|\.[0-9a-f]{32}", "", full)
        order = seen.setdefault(plain, {})
        number = order.setdefault(full, len(order) + 1)
        result.append(plain if number == 1 else f"{plain}#{number}")
    return result


def build(target_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    for pattern in ("my*", "libmy*"):
        for old in (target_dir / "release/deps").glob(pattern):
            old.unlink()
    for source in SOURCES:
        if source.endswith(".rs"):
            (HERE / source).touch()
    subprocess.run(BUILD, cwd=HERE / "harness", env=env, check=True)
    bodies = []
    for path in sorted((target_dir / "release/deps").glob("mybin-*.o")):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        for names, code, rows in object_functions(raw):
            plain = re.sub(r"17h[0-9a-f]{16}E$", "E", names[0])
            if SYMBOL in plain:
                bodies.append((plain, bytes(code),
                               [{"offset": o, "kind": k, "addend": a, "width": 4} for o, k, a in rows],
                               relocation_symbols(raw, names[0])))
    return bodies


def row_type(symbols):
    """Row type named by the rebuilt book destructor."""
    return re.search(r"BookRows\$LT\$mylib\.\.book\.\.(\w+?)\$GT\$", symbols[7]).group(1)


def generate(node, target_dir):
    built, records, bodies = build(target_dir), [], b""
    for start, end, _, row in TARGETS:
        target = node.read(start, end - start)
        hits = [b for b in built if len(b[1]) == len(target) and row_type(b[3]) == row[0]
                and compare(b[1], target, b[2])["relocation_qualified"]]
        require(len(hits) == 1, f"{start:#x}: expected one compiled match, found {len(hits)}")
        symbol, code, relocations, symbols = hits[0]
        result = compare(code, target, relocations)
        records.append({"id": f"node115-info-api-i3921-{start:x}", "start": start, "end": end,
                        "symbol": symbol, "source_offset": len(bodies), "target_sha256": sha(target),
                        "source_body_sha256": sha(code), "relocations": relocations,
                        "relocation_symbols": symbols,
                        "comparison": {k: result[k] for k in
                                       ("bytes", "raw_equal_bytes", "relocation_bytes", "raw_equal",
                                        "relocation_qualified")}})
        bodies += code
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    return {"work_item": HERE.name, "component": "info-api", "target": {"path": NODE, "sha256": SHA},
            "rustc": version, "build": BUILD, "bodies_sha256": sha(bodies),
            "sources": {p: sha((HERE / p).read_bytes()) for p in SOURCES}, "records": records}, bodies


def check(doc, bodies, node):
    require(doc["target"] == {"path": NODE, "sha256": SHA}, "target identity")
    require(sha(bodies) == doc["bodies_sha256"], "bodies digest")
    require(doc["sources"] == {p: sha((HERE / p).read_bytes()) for p in SOURCES}, "source digests")
    require(node.locations() == LOCATIONS, "panic locations")
    require(len(doc["records"]) == len(TARGETS), "record count")
    for row, (start, end, market, kind) in zip(doc["records"], TARGETS):
        require((row["start"], row["end"]) == (start, end) and node.fdes.get(start) == end, "FDE bounds")
        require(SYMBOL in row["symbol"], "claimed symbol")
        target = node.read(start, end - start)
        code = bodies[row["source_offset"]:row["source_offset"] + end - start]
        require(sha(target) == row["target_sha256"] and sha(code) == row["source_body_sha256"], "body digest")
        result = compare(code, target, row["relocations"])
        require(result["relocation_qualified"], f"{start:#x}: bytes differ outside relocations")
        require(all(result[k] == v for k, v in row["comparison"].items()), "recorded comparison")
        linked = [start + r["offset"] - r["addend"]
                  + struct.unpack_from("<i", target, r["offset"])[0] for r in row["relocations"]]
        expected = destinations(market, kind)
        require(linked == expected, f"{start:#x}: relocation destinations {[hex(x) for x in linked]}")
        symbols = row["relocation_symbols"]
        require(len(symbols) == len(linked) and row_type(symbols) == kind[0], "row type")
        # One rebuilt symbol per linked address and one address per symbol.
        pairs = set(zip(symbols, linked))
        require(len(pairs) == len(set(symbols)) == len(set(linked)), f"{start:#x}: symbol identity")
        require(struct.unpack_from("<I", code, 0x35)[0] == market[0], "market list offset")


def controls(doc, bodies, node):
    def flipped(position):
        return bodies[:position] + bytes([bodies[position] ^ 1]) + bodies[position + 1:]

    def edit(change):
        bad = copy.deepcopy(doc)
        change(bad)
        return bad, bodies

    def corrupt_rehashed():
        bad, data = copy.deepcopy(doc), flipped(0x0D)
        bad["bodies_sha256"] = sha(data)
        bad["records"][0]["source_body_sha256"] = sha(data[:2099])
        return bad, data

    def swapped(one, two):
        bad = copy.deepcopy(doc)
        a, b = bad["records"][one], bad["records"][two]
        for key in ("source_offset", "source_body_sha256", "relocations", "relocation_symbols"):
            a[key], b[key] = b[key], a[key]
        return bad, bodies

    def crossed_callees(d):
        names = d["records"][0]["relocation_symbols"]
        names[1], names[2] = names[2], names[1]
        names[3] = names[1]

    cases = {
        "target digest": edit(lambda d: d["target"].update(sha256="0" * 64)),
        "flipped body": (doc, flipped(0)),
        "rehashed instruction change": corrupt_rehashed(),
        "dropped relocation": edit(lambda d: d["records"][0]["relocations"].pop()),
        "moved relocation": edit(lambda d: d["records"][0]["relocations"][0].update(offset=3)),
        "shortened extent": edit(lambda d: d["records"][1].update(end=0x22B7502)),
        "swapped market": swapped(0, 3),
        "swapped row type": swapped(0, 2),
        "one symbol at two addresses": edit(crossed_callees),
    }
    for name, (bad, data) in cases.items():
        try:
            check(bad, data, node)
        except ValueError:
            print("rejected:", name)
        else:
            raise SystemExit("negative control accepted: " + name)
    return len(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT / "work/target/info-api-batch-2")
    args = parser.parse_args()
    node = Node()
    if args.generate:
        doc, bodies = generate(node, args.target_dir)
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_217_2304)
    bodies = (HERE / "bodies.bin").read_bytes()
    check(doc, bodies, node)
    if args.rebuild:
        require(generate(node, args.target_dir) == (doc, bodies), "rebuild differs from the record")
        print("rebuild: identical bodies and records")
    if args.self_test:
        print(f"{controls(doc, bodies, node)} negative controls rejected")
    rows = [r["comparison"] for r in doc["records"]]
    print(f"PASS: {len(rows)} FDEs, {sum(r['bytes'] for r in rows)} B compared, "
          f"{sum(r['raw_equal_bytes'] for r in rows)} raw-equal, "
          f"{sum(r['relocation_bytes'] for r in rows)} relocation bytes, 0 other differences")


if __name__ == "__main__":
    main()
