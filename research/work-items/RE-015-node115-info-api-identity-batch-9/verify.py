#!/usr/bin/env python3
"""Compare rustc output with the #115 destructors of the request handler chain. Static; runs no node code."""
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
    f"harness/{name}" for crate, files in (
        ("mybin", ["main"]), ("myinner", ["axum", "lib", "request", "timer"]), ("mylib", ["lib"]))
    for name in (f"{crate}/Cargo.toml", *(f"{crate}/src/{file}.rs" for file in files)))]
BUILD = ["cargo", "+1.95.0", "rustc", "-p", "mybin", "--bin", "mybin", "--release",
         "--offline", "--locked", "--", "-C", "save-temps"]
HASH = r"17h[0-9a-f]{16}E"


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def drop(name, tail=""):
    return r"_ZN4core3ptr\d+drop_in_place\$LT\$" + name + r"\$GT\$" + HASH + tail


def task(name):
    return drop(r"mylib\.\." + name + r"\.\.\$u7b\$\$u7b\$closure\$u7d\$\$u7d\$")


def extractor(kind, method):
    closure = r"\.\.\$u7b\$\$u7b\$closure\$u7d\$\$u7d\$"
    return drop(r"\$LT\$myinner\.\.axum\.\." + kind + r"\$LT\$.*\.\." + method + closure, r"(\.llvm\.\d+)?")


# Record name -> complete FDE and the rebuilt symbol it must come from.
FUNCTIONS = {
    "drop request, encoding path": (0x26B1890, 0x26B1902, drop(r"myinner\.\.request\.\.InfoRequest", r"\.llvm\.\d+")),
    "drop delay": (0x2DD6E70, 0x2DD6EF7, task("delay")),
    "drop run": (0x2DE05E0, 0x2DE0726, task("run")),
    "drop logged": (0x2DE0FD0, 0x2DE1093, task("logged")),
    "drop handle_request": (0x2DE1540, 0x2DE15C7, task("handle_request")),
    "drop body extractor": (0x2DEE600, 0x2DEE6D6, extractor("Json", "from_request")),
    "drop handler call": (0x2DF63C0, 0x2DF64D0, task(r"InfoHandler\.\.handle")),
    "drop answer": (0x2DFC510, 0x2DFC56A, task("answer")),
    "drop request": (0x2DFC630, 0x2DFC6A2, drop(r"myinner\.\.request\.\.InfoRequest")),
    "request name": (0x2ED5280, 0x2ED52AE, r"_ZN7myinner7request11InfoRequest4name" + HASH),
}
DEALLOC, ABORT, UNWIND = 0x64DF4A0, 0x64DF4C0, 0x63F0A50
DROP_OWNER = 0x64E72F0
DROP_DRIVER_A, DROP_DRIVER_B, DROP_TIMER = 0x64DFDC8, 0x64DFDB8, 0x2DFEC10
DROP_VALUE, DROP_PARTS, DROP_BODY = 0x2DF7C40, 0x2DF6B30, 0x2DF7370
REQUEST, SHARED, DELAY, RUN, LOGGED, HANDLE = 0x2DFC630, 0x2DED680, 0x2DD6E70, 0x2DE05E0, 0x2DE0FD0, 0x2DF63C0
REQUEST_JUMPS, ENCODED_JUMPS, NAME_LENGTHS, NAMES = 0x615C74, 0x5F3174, 0x641928, 0x6460D58
WEIGHTS, REQUESTS = 0x618238, 55
# Import slots and the functions they point to.
SLOTS = {DROP_OWNER: 0x5A8D2D0, DROP_DRIVER_A: 0x5CE8DA0, DROP_DRIVER_B: 0x5CE86D0}
# Tags that own one string. Tag 0, the file snapshot, owns an optional string and a path.
STRING_TAGS = {3, 6, 7, 9, 11, 12, 18, 31, 32, 34, 38, 43}
# Linked destination of every relocation, in field order.
DESTINATIONS = {
    "drop request, encoding path": [ENCODED_JUMPS, DEALLOC, DEALLOC],
    "drop delay": [DROP_DRIVER_A, DROP_DRIVER_B, DROP_TIMER, DROP_TIMER, UNWIND, ABORT],
    "drop run": [SHARED, REQUEST, DELAY, REQUEST, SHARED, HANDLE, DROP_VALUE, SHARED, REQUEST, REQUEST,
                 DROP_VALUE, SHARED, REQUEST, UNWIND, ABORT],
    "drop logged": [RUN, DROP_OWNER, REQUEST, DROP_OWNER, SHARED, SHARED, DROP_OWNER, UNWIND, ABORT],
    "drop handle_request": [LOGGED, REQUEST, DROP_OWNER, SHARED, SHARED, UNWIND, ABORT],
    "drop body extractor": [DEALLOC, DROP_PARTS, DROP_BODY, DEALLOC, UNWIND, DROP_BODY, UNWIND, ABORT],
    "drop handler call": [DEALLOC, SHARED, SHARED, REQUEST, DEALLOC, SHARED, UNWIND, ABORT, UNWIND, REQUEST,
                          UNWIND],
    "drop answer": [HANDLE, SHARED, REQUEST, REQUEST, UNWIND],
    "drop request": [REQUEST_JUMPS, DEALLOC, DEALLOC],
    "request name": [NAME_LENGTHS, NAMES],
}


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

    def requests(self, pointers):
        """Name and base weight per request tag."""
        lengths = struct.unpack(f"<{REQUESTS}Q", self.read(NAME_LENGTHS, 8 * REQUESTS))
        weights = struct.unpack(f"<{REQUESTS}Q", self.read(WEIGHTS, 8 * REQUESTS))
        return [(self.read(pointers[NAMES + 8 * tag], length).decode(), weight)
                for tag, (length, weight) in enumerate(zip(lengths, weights))]

    def freed_tags(self, table, start):
        """Tags that free one string, and tags that free a file snapshot."""
        entries = [table + entry - start for entry in struct.unpack("<44i", self.read(table, 176))]
        return ({tag for tag, entry in enumerate(entries) if entry == 0x2F},
                {tag for tag, entry in enumerate(entries) if entry == 0x4A})


def relocation_symbols(raw, symbol, seen):
    """Symbol of each relocation in one function section, in field order.

    Hashes are removed; instantiations that differ only by hash get `#2`, `#3`, ...
    Section and compiler-unit decorations are removed, so a name means one function in every object.
    `seen` carries that numbering across functions.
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
        result.append(numbered(full, seen))
    return result


def numbered(full, seen):
    full = full.removeprefix(".text.")
    plain = re.sub(r"17h[0-9a-f]{16}E|\.[0-9a-f]{32}|(?<=\.llvm)\.\d+", "", full)
    order = seen.setdefault(plain, {})
    number = order.setdefault(full, len(order) + 1)
    return plain if number == 1 else f"{plain}#{number}"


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
                                   relocation_symbols(raw, names[0], seen), numbered(names[0], seen)))
    return bodies


def generate(node, target_dir):
    built = build(target_dir)
    require(sorted(b[0] for b in built) == sorted(FUNCTIONS), "one function per record")
    built.sort(key=lambda b: FUNCTIONS[b[0]][0])
    records, blob = [], b""
    for name, _, code, relocations, symbols, own in built:
        start, end, _ = FUNCTIONS[name]
        target = node.read(start, end - start)
        require(len(code) == len(target), f"{name} length")
        result = compare(code, target, relocations)
        require(result["relocation_qualified"], f"{name} bytes differ outside relocations")
        records.append({"id": f"node115-info-api-i3921-{start:x}", "start": start, "end": end,
                        "symbol": name, "rebuilt_symbol": own, "source_offset": len(blob), "target_sha256": sha(target),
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
    rows = re.findall(r"^    (\w+) (\d+),$", (HERE / "harness/myinner/src/request.rs").read_text(), re.M)
    require([(f"InfoRequest::{name}", int(weight)) for name, weight in rows] == node.requests(pointers),
            "request names and weights")
    for table, start in ((REQUEST_JUMPS, 0x2DFC630), (ENCODED_JUMPS, 0x26B1890)):
        require(node.freed_tags(table, start) == (STRING_TAGS, {0}), "request payloads")
    require({slot: pointers[slot] for slot in SLOTS} == SLOTS, "import slots")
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
        pairs |= {(row["rebuilt_symbol"], start), *zip(row["relocation_symbols"], linked)}
    require(offset == len(blob), "unclaimed bytes")
    # One rebuilt symbol per linked address and one address per symbol.
    require(len(pairs) == len({s for s, _ in pairs}) == len({d for _, d in pairs}), "symbol identity")


def controls(doc, blob, node):
    def flipped(position):
        return blob[:position] + bytes([blob[position] ^ 1]) + blob[position + 1:]

    def edit(change):
        bad = copy.deepcopy(doc)
        change(bad)
        return bad, blob

    def rehashed():
        bad, data = copy.deepcopy(doc), flipped(0x02)
        bad["bodies_sha256"] = sha(data)
        first = bad["records"][0]
        first["source_body_sha256"] = sha(data[:first["end"] - first["start"]])
        return bad, data

    def position(d, name):
        return next(r for r in d["records"] if r["symbol"] == name)

    def rename(name, address, symbol):
        def change(d):
            position(d, name)["relocation_symbols"][DESTINATIONS[name].index(address)] = symbol
        return change

    def share(name, one, other):
        def change(d):
            names, where = position(d, name)["relocation_symbols"], DESTINATIONS[name].index
            names[where(other)] = names[where(one)]
        return change

    def merge(d):
        position(d, "drop request")["rebuilt_symbol"] = position(d, "drop request, encoding path")["rebuilt_symbol"]

    cases = {
        "target digest": edit(lambda d: d["target"].update(sha256="0" * 64)),
        "flipped body": (doc, flipped(0)),
        "rehashed instruction change": rehashed(),
        "dropped relocation": edit(lambda d: d["records"][0]["relocations"].pop()),
        "moved relocation": edit(lambda d: d["records"][0]["relocations"][0].update(offset=1)),
        "shortened extent": edit(lambda d: d["records"][0].update(end=d["records"][0]["end"] - 1)),
        "changed source": edit(lambda d: d["sources"].update({SOURCES[-1]: "0" * 64})),
        "missing record": edit(lambda d: d["records"].pop()),
        "one symbol for both request destructors": edit(merge),
        "other function at a rebuilt address": edit(rename("drop answer", HANDLE, "other handler destructor")),
        "separate deallocator": edit(rename("drop body extractor", DEALLOC, "other deallocator")),
        "shared driver destructor": edit(share("drop delay", DROP_DRIVER_A, DROP_DRIVER_B)),
        "separate owner destructor": edit(rename("drop logged", DROP_OWNER, "other owner destructor")),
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
    parser.add_argument("--target-dir", type=Path, default=ROOT / "work/target/info-api-batch-9")
    args = parser.parse_args()
    node = Node()
    if args.generate:
        doc, bodies = generate(node, args.target_dir)
        (HERE / "bodies.bin").write_bytes(bodies)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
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
