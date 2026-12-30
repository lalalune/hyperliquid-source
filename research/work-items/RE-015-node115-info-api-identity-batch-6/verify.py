#!/usr/bin/env python3
"""Compare rustc output with the #115 cached small-vault summaries body. Static; runs no node code."""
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
    f"harness/{name}" for crate, source in (("mybin", "main"), ("myinner", "lib"), ("mylib", "lib"))
    for name in (f"{crate}/Cargo.toml", f"{crate}/src/{source}.rs"))]
BUILD = ["cargo", "+1.95.0", "rustc", "-p", "mybin", "--bin", "mybin", "--release",
         "--offline", "--locked", "--", "-C", "save-temps"]
# Record name -> complete FDE and the rebuilt symbol it must come from.
FUNCTIONS = {
    "small_vault_summaries": (
        0x2969340, 0x29698C1,
        r"_ZN5mylib21small_vault_summaries28_\$u7b\$\$u7b\$closure\$u7d\$\$u7d\$17h[0-9a-f]{16}E"),
}
MALLOC, DEALLOC, ALLOC_ERROR, ABORT, UNWIND = 0x64DF480, 0x64DF4A0, 0x64DF490, 0x64DF4C0, 0x63F0A50
RESUMED_PANIC, RESUMED, NOW = 0x64E1360, 0x64E1368, 0x64E0990
JUMPS, COUNT, COMPUTE = 0x5FFF38, 0x6442ED0, 0x64430F0
NUM_VAULTS, GET_LEN, SUMMARIES, UPDATE, GET = 0x60172A, 0x601734, 0x60170D, 0x601751, 0x60176D
LEN_AT, UPDATE_AT, GET_AT, OUTER, NESTED = 0x6441B08, 0x6441B20, 0x6441B38, 0x6441AF0, 0x6441AC0
TRACK_LEN, TRACK_UPDATE, TRACK_GET = 0x29B8740, 0x29D5AE0, 0x29BB680
DROP_BOX, DROP_QUERY, DROP_NESTED = 0x29E1C90, 0x29ECF10, 0x29EBD90
FILE = "info_server/src/abci_state_info_handler.rs"
LOCATIONS = {OUTER: (FILE, 600, 86), LEN_AT: (FILE, 602, 46), UPDATE_AT: (FILE, 604, 47),
             GET_AT: (FILE, 611, 43), NESTED: (FILE, 686, 1)}
# Lock and query labels; the length is an immediate in the compared bytes.
LABELS = {NUM_VAULTS: "num_vaults", GET_LEN: "small_vault_summaries_get_len",
          SUMMARIES: "compute_small_vault_summaries", UPDATE: "small_vault_summaries_update",
          GET: "small_vault_summaries_get"}
# Boxed query vtables: destructor, size, alignment.
VTABLES = {COUNT: (DROP_QUERY, 48, 8), COMPUTE: (DROP_QUERY, 48, 8)}
# Linked destination of every relocation, in field order.
DESTINATIONS = {
    "small_vault_summaries": [
        JUMPS, NUM_VAULTS, MALLOC, COUNT, JUMPS, DEALLOC, GET_LEN, LEN_AT, TRACK_LEN, SUMMARIES,
        MALLOC, COMPUTE, DEALLOC, UPDATE, UPDATE_AT, TRACK_UPDATE, NOW, GET, GET_AT, TRACK_GET,
        ALLOC_ERROR, ALLOC_ERROR, OUTER, RESUMED_PANIC, OUTER, RESUMED, NESTED, RESUMED_PANIC, NESTED,
        RESUMED, DEALLOC, DEALLOC, UNWIND, UNWIND, DROP_BOX, ABORT, DROP_BOX, DROP_QUERY, DROP_NESTED,
        ABORT, ABORT, DROP_QUERY, UNWIND, ABORT],
}


def _strict_object_pairs_216_2234(pairs):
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

    def pointers(self):
        rela = next(s for s in self.sections if s["name"] == ".rela.dyn")
        return {slot: addend for slot, _, addend in struct.iter_unpack(
            "<QQq", self.data[rela["offset"]:rela["offset"] + rela["size"]])}

    def locations(self, pointers):
        found = {}
        for slot in LOCATIONS:
            size, line, column = struct.unpack("<QII", self.read(slot + 8, 16))
            found[slot] = (self.read(pointers[slot], size).decode(), line, column)
        return found

    def vtables(self, pointers):
        return {slot: (pointers[slot], *struct.unpack("<QQ", self.read(slot + 8, 16))) for slot in VTABLES}


def relocation_symbols(raw, symbol, seen):
    """Symbol of each relocation in one function section, in field order.

    Hashes are removed; instantiations that differ only by hash get `#2`, `#3`, ...
    `seen` carries that numbering across functions, so a name means one symbol everywhere.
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
    result = []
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
    bodies, seen = [], {}
    for path in sorted((target_dir / "release/deps").glob("mybin-*.o")):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF":
            continue
        for names, code, rows in object_functions(raw):
            for name, (_, _, pattern) in FUNCTIONS.items():
                if re.fullmatch(pattern, names[0]):
                    bodies.append((name, path.name, bytes(code),
                                   [{"offset": o, "kind": k, "addend": a, "width": 4} for o, k, a in rows],
                                   relocation_symbols(raw, names[0], seen)))
    return bodies


def generate(node, target_dir):
    built = build(target_dir)
    require(sorted(b[0] for b in built) == sorted(FUNCTIONS), "one function per record")
    require(len({b[1] for b in built}) == 1, "functions share one object")
    built.sort(key=lambda b: FUNCTIONS[b[0]][0])
    records, blob = [], b""
    for name, _, code, relocations, symbols in built:
        start, end, _ = FUNCTIONS[name]
        target = node.read(start, end - start)
        require(len(code) == len(target), f"{name} length")
        result = compare(code, target, relocations)
        require(result["relocation_qualified"], f"{name} bytes differ outside relocations")
        records.append({"id": f"node115-info-api-i3921-{start:x}", "start": start, "end": end,
                        "symbol": name, "source_offset": len(blob), "target_sha256": sha(target),
                        "source_body_sha256": sha(code), "relocations": relocations,
                        "relocation_symbols": symbols,
                        "comparison": {k: result[k] for k in
                                       ("bytes", "raw_equal_bytes", "relocation_bytes", "raw_equal",
                                        "relocation_qualified")}})
        blob += code
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    return {"work_item": HERE.name, "component": "info-api", "target": {"path": NODE, "sha256": SHA},
            "rustc": version, "build": BUILD, "bodies_sha256": sha(blob),
            "sources": {p: sha((HERE / p).read_bytes()) for p in SOURCES}, "records": records}, blob


def check(doc, blob, node):
    require(doc["target"] == {"path": NODE, "sha256": SHA}, "target identity")
    require(sha(blob) == doc["bodies_sha256"], "bodies digest")
    require(doc["sources"] == {p: sha((HERE / p).read_bytes()) for p in SOURCES}, "source digests")
    pointers = node.pointers()
    require(node.locations(pointers) == LOCATIONS, "panic locations")
    require(node.vtables(pointers) == VTABLES, "boxed query vtables")
    require({a: node.read(a, len(t)).decode() for a, t in LABELS.items()} == LABELS, "labels")
    require([(r["symbol"], r["start"], r["end"]) for r in doc["records"]] ==
            sorted(((n, w[0], w[1]) for n, w in FUNCTIONS.items()), key=lambda r: r[1]), "claimed FDEs")
    pairs, offset = set(), 0
    for row in doc["records"]:
        start, end, name = row["start"], row["end"], row["symbol"]
        require(node.fdes.get(start) == end, "FDE bounds")
        require(row["source_offset"] == offset, "body offset")
        code, target = blob[offset:offset + end - start], node.read(start, end - start)
        offset += end - start
        require(sha(target) == row["target_sha256"] and sha(code) == row["source_body_sha256"], "body digest")
        result = compare(code, target, row["relocations"])
        require(result["relocation_qualified"], "bytes differ outside relocations")
        require(all(result[k] == v for k, v in row["comparison"].items()), "recorded comparison")
        linked = [start + r["offset"] - r["addend"] + struct.unpack_from("<i", target, r["offset"])[0]
                  for r in row["relocations"]]
        require(linked == DESTINATIONS[name], f"{name} destinations {[hex(x) for x in linked]}")
        require(len(row["relocation_symbols"]) == len(linked), "symbol count")
        pairs |= set(zip(row["relocation_symbols"], linked))
    require(offset == len(blob), "unclaimed bytes")
    # Across both bodies: one rebuilt symbol per linked address and one address per symbol.
    require(len(pairs) == len({s for s, _ in pairs}) == len({d for _, d in pairs}), "symbol identity")


def controls(doc, blob, node):
    def flipped(position):
        return blob[:position] + bytes([blob[position] ^ 1]) + blob[position + 1:]

    def edit(change):
        bad = copy.deepcopy(doc)
        change(bad)
        return bad, blob

    def rehashed():
        bad, data = copy.deepcopy(doc), flipped(0x0D)
        bad["bodies_sha256"] = sha(data)
        first = bad["records"][0]
        first["source_body_sha256"] = sha(data[:first["end"] - first["start"]])
        return bad, data

    def rename(record, address, symbol):
        def change(d):
            row = d["records"][record]
            row["relocation_symbols"][DESTINATIONS[row["symbol"]].index(address)] = symbol
        return change

    def share(one, other):
        def change(d):
            names = d["records"][0]["relocation_symbols"]
            where = DESTINATIONS["small_vault_summaries"].index
            names[where(other)] = names[where(one)]
        return change

    cases = {
        "target digest": edit(lambda d: d["target"].update(sha256="0" * 64)),
        "flipped body": (doc, flipped(0)),
        "rehashed instruction change": rehashed(),
        "dropped relocation": edit(lambda d: d["records"][0]["relocations"].pop()),
        "moved relocation": edit(lambda d: d["records"][0]["relocations"][0].update(offset=1)),
        "shortened extent": edit(lambda d: d["records"][0].update(end=FUNCTIONS["small_vault_summaries"][1] - 1)),
        "changed source": edit(lambda d: d["sources"].update({SOURCES[-1]: "0" * 64})),
        "missing record": edit(lambda d: d["records"].pop()),
        "separate location for one panic": edit(rename(0, OUTER, "other location")),
        "separate query destructor": edit(rename(0, DROP_QUERY, "other destructor")),
        "shared query vtable": edit(share(COUNT, COMPUTE)),
        "shared lock scope": edit(share(TRACK_LEN, TRACK_GET)),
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
    parser.add_argument("--target-dir", type=Path, default=ROOT / "work/target/info-api-batch-6")
    args = parser.parse_args()
    node = Node()
    if args.generate:
        doc, bodies = generate(node, args.target_dir)
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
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
