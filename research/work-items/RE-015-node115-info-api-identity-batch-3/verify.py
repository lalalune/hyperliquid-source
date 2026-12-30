#!/usr/bin/env python3
"""Compare rustc output with the #115 position row builder. Static; runs no node code."""
import argparse
import copy
import hashlib
from itertools import accumulate
import json
import operator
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
SYMBOL = "5mylib3row12position_row"
START, END = 0x514D080, 0x514D953
# Panic locations named by the relocations. One record per address: the two size-decimal
# lookups share 0x64768a8 and the two overflow reports share 0x648ba50.
LOCATIONS = {0x64768A8: ("l1/src/perp_meta.rs", 163, 38),
             0x6478258: ("l1/src/perp_meta.rs", 287, 28),
             0x648B990: ("l1/src/dex_registry/clearinghouses.rs", 11, 29),
             0x648BA38: ("l1/src/qtys/mod.rs", 847, 1),
             0x648BA50: ("l1/src/qtys/impl_ntl.rs", 70, 1),
             0x64A2AE0: ("l1/src/clearinghouse/oracle/oracle.rs", 433, 18),
             0x64A2AF8: ("info_server/src/f_types/position.rs", 63, 68)}
SIZE, PRICE, DEX, ENTRY, NTL, MARK, PRODUCT = LOCATIONS
DROP_ERROR, OVERFLOW, LIQUIDATION, TIERS = 0x44E0810, 0x64E4EA8, 0x64E7F28, 0x64E6DC0
CACHE_ENTRY, CACHE_INSERT, TIER_RANGE, BTREE_BACK = 0x4DCDBD0, 0x4DA4790, 0x3CD80D0, 0x3913C60
MALLOC, DEALLOC, ALLOC_ERROR, MEMCPY = 0x64DF480, 0x64DF4A0, 0x64DF498, 0x64DF508
RESULT_FAILED, OPTION_FAILED, BOUNDS = 0x64DF6A0, 0x64DF830, 0x64DF620
SUB_OVERFLOW, ABORT, UNWIND = 0x64DF848, 0x64DF4C0, 0x63F0A50
MESSAGE, ERROR_VTABLE, INT_ERROR_VTABLE = 0x7D3212, 0x648C5F8, 0x648C598
U64_HIGH, U64_BIAS, MILLION, MILLION_PAIR = 0x451210, 0x450170, 0x4599A0, 0x450E80
# The node holds two equal 256-entry tables here; price and size scaling use different ones.
PRICE_POW10, SIZE_POW10 = 0x91B7C0, 0x91EA50
# Linked destination of every relocation, in field order.
DESTINATIONS = [
    DROP_ERROR, NTL, OVERFLOW, CACHE_ENTRY, CACHE_INSERT, MESSAGE, ERROR_VTABLE, DEX, RESULT_FAILED,
    U64_HIGH, U64_BIAS, PRICE_POW10, LIQUIDATION, U64_HIGH, U64_BIAS, TIERS, TIER_RANGE, BTREE_BACK,
    MALLOC, MEMCPY, SIZE_POW10, MILLION, U64_HIGH, U64_BIAS, MILLION_PAIR, PRODUCT, OPTION_FAILED,
    SIZE, OPTION_FAILED, SIZE, OPTION_FAILED, NTL, OVERFLOW, MARK, BOUNDS, MESSAGE,
    INT_ERROR_VTABLE, ENTRY, RESULT_FAILED, PRICE, SUB_OVERFLOW, ALLOC_ERROR, DROP_ERROR, ABORT,
    UNWIND, DEALLOC, UNWIND]


def _strict_object_pairs_212_2034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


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


def generate(node, target_dir):
    target = node.read(START, END - START)
    hits = [b for b in build(target_dir) if len(b[1]) == len(target)
            and compare(b[1], target, b[2])["relocation_qualified"]]
    require(len(hits) == 1, f"expected one compiled match, found {len(hits)}")
    symbol, code, relocations, symbols = hits[0]
    result = compare(code, target, relocations)
    record = {"id": f"node115-info-api-i3921-{START:x}", "start": START, "end": END,
              "symbol": symbol, "source_offset": 0, "target_sha256": sha(target),
              "source_body_sha256": sha(code), "relocations": relocations,
              "relocation_symbols": symbols,
              "comparison": {k: result[k] for k in
                             ("bytes", "raw_equal_bytes", "relocation_bytes", "raw_equal",
                              "relocation_qualified")}}
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    return {"work_item": HERE.name, "component": "info-api", "target": {"path": NODE, "sha256": SHA},
            "rustc": version, "build": BUILD, "bodies_sha256": sha(code),
            "sources": {p: sha((HERE / p).read_bytes()) for p in SOURCES}, "records": [record]}, code


def check(doc, code, node):
    require(doc["target"] == {"path": NODE, "sha256": SHA}, "target identity")
    require(sha(code) == doc["bodies_sha256"], "bodies digest")
    require(doc["sources"] == {p: sha((HERE / p).read_bytes()) for p in SOURCES}, "source digests")
    require(node.locations() == LOCATIONS, "panic locations")
    table = struct.pack("<256d", *accumulate([1.0] + [10.0] * 255, operator.mul))
    require(node.read(PRICE_POW10, 2048) == table == node.read(SIZE_POW10, 2048), "scale tables")
    require(len(doc["records"]) == 1, "record count")
    row = doc["records"][0]
    require((row["start"], row["end"]) == (START, END) and node.fdes.get(START) == END, "FDE bounds")
    require(SYMBOL in row["symbol"] and row["source_offset"] == 0, "claimed symbol")
    target = node.read(START, END - START)
    require(sha(target) == row["target_sha256"] and sha(code) == row["source_body_sha256"], "body digest")
    result = compare(code, target, row["relocations"])
    require(result["relocation_qualified"], "bytes differ outside relocations")
    require(all(result[k] == v for k, v in row["comparison"].items()), "recorded comparison")
    linked = [START + r["offset"] - r["addend"] + struct.unpack_from("<i", target, r["offset"])[0]
              for r in row["relocations"]]
    require(linked == DESTINATIONS, f"relocation destinations {[hex(x) for x in linked]}")
    # One rebuilt symbol per linked address and one address per symbol.
    symbols = row["relocation_symbols"]
    require(len(symbols) == len(linked), "symbol count")
    pairs = set(zip(symbols, linked))
    require(len(pairs) == len(set(symbols)) == len(set(linked)), "symbol identity")


def controls(doc, code, node):
    def flipped(position):
        return code[:position] + bytes([code[position] ^ 1]) + code[position + 1:]

    def edit(change):
        bad = copy.deepcopy(doc)
        change(bad)
        return bad, code

    def rehashed():
        bad, data = copy.deepcopy(doc), flipped(0x0D)
        bad["bodies_sha256"] = bad["records"][0]["source_body_sha256"] = sha(data)
        return bad, data

    def merged_tables(d):
        names = d["records"][0]["relocation_symbols"]
        names[DESTINATIONS.index(SIZE_POW10)] = names[DESTINATIONS.index(PRICE_POW10)]

    def split_location(d):
        d["records"][0]["relocation_symbols"][DESTINATIONS.index(SIZE)] += "#2"

    cases = {
        "target digest": edit(lambda d: d["target"].update(sha256="0" * 64)),
        "flipped body": (doc, flipped(0)),
        "rehashed instruction change": rehashed(),
        "dropped relocation": edit(lambda d: d["records"][0]["relocations"].pop()),
        "moved relocation": edit(lambda d: d["records"][0]["relocations"][0].update(offset=3)),
        "shortened extent": edit(lambda d: d["records"][0].update(end=END - 1)),
        "changed source": edit(lambda d: d["sources"].update({SOURCES[-1]: "0" * 64})),
        "one symbol for both scale tables": edit(merged_tables),
        "two symbols for one location": edit(split_location),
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
    parser.add_argument("--target-dir", type=Path, default=ROOT / "work/target/info-api-batch-3")
    args = parser.parse_args()
    node = Node()
    if args.generate:
        doc, bodies = generate(node, args.target_dir)
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_212_2034)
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
