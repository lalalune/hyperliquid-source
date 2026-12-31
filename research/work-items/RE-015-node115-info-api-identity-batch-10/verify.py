#!/usr/bin/env python3
"""Compare rustc output with the #115 request handler body. Static; runs no node code."""
import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
# Batch 9 compares the destructors of the same futures; its node reader and symbol numbering are reused.
_spec = importlib.util.spec_from_file_location(
    "info_api_batch_9", HERE.parent / "RE-015-node115-info-api-identity-batch-9/verify.py")
batch9 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch9)
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE, SHA, BUILD = batch9.NODE, batch9.SHA, batch9.BUILD
Node, require, sha = batch9.Node, batch9.require, batch9.sha
START, END = 0x2E3ED10, 0x2E414D3
SOURCES = ["harness/Cargo.lock", "harness/Cargo.toml", *(
    f"harness/{name}" for crate, files in (
        ("mybin", ["main"]), ("myinner", ["axum", "error", "lib", "request", "timer"]), ("mylib", ["lib"]))
    for name in (f"{crate}/Cargo.toml", *(f"{crate}/src/{file}.rs" for file in files))),
    *sorted(str(p.relative_to(HERE)) for p in (HERE / "harness/vendor").rglob("*") if p.is_file())]
SYMBOL = (r"_ZN80_\$LT\$F\$u20\$as\$u20\$myinner\.\.axum\.\.Handler\$LT\$.*"
          r"4call28_\$u7b\$\$u7b\$closure\$u7d\$\$u7d\$17h[0-9a-f]{16}E")
CALL, PC, GOT = 4, 2, 9
# Every linked destination: address -> (relocation kind, number of uses, meaning).
DESTINATIONS = {
    0x450170: (PC, 2, "constant"), 0x451210: (PC, 2, "constant"),
    0x458D50: (PC, 2, "constant"), 0x459010: (PC, 3, "constant"),
    0x616438: (PC, 7, "jump tables"), 0x618238: (PC, 1, "weight table"),
    0x26B1890: (CALL, 2, "drop request, encoding path"), 0x273BF30: (CALL, 1, "request serializer"),
    0x29E8CC0: (CALL, 1, "drop address extractor"), 0x29EBCA0: (CALL, 1, "drop service body"),
    0x2B92590: (CALL, 1, "build HTTP response"), 0x2D4F790: (CALL, 1, "poll sleep"),
    0x2DD6E70: (CALL, 2, "drop delay"), 0x2DDFA00: (CALL, 2, "drop reply"),
    0x2DE05E0: (CALL, 2, "drop run"), 0x2DE0FD0: (CALL, 3, "drop logged"),
    0x2DE1540: (CALL, 1, "drop handle_request"), 0x2DEC8E0: (CALL, 4, "drop boxed service future"),
    0x2DED680: (CALL, 10, "drop service handles"), 0x2DEE600: (CALL, 1, "drop body extractor"),
    0x2DF63C0: (CALL, 2, "drop handler call"), 0x2DF6730: (CALL, 1, "drop action error"),
    0x2DF6B30: (CALL, 2, "drop request parts"), 0x2DF7230: (CALL, 1, "drop I/O error"),
    0x2DF7370: (CALL, 2, "drop HTTP body"), 0x2DF7C40: (CALL, 2, "drop JSON value"),
    0x2DF93D0: (CALL, 3, "drop header map"), 0x2DFA5B0: (CALL, 1, "drop route closure"),
    0x2DFC510: (CALL, 1, "drop answer"), 0x2DFC630: (CALL, 6, "drop request"),
    0x2DFEC10: (CALL, 2, "drop timer"), 0x2DFECA0: (CALL, 1, "drop sleep"),
    0x5C84210: (CALL, 2, "Timespec::sub_timespec"), 0x5C842E0: (CALL, 4, "Timespec::now"),
    0x63F0A50: (CALL, 2, "_Unwind_Resume"),
    0x64411D8: (PC, 1, "address extractor vtable"), 0x6441E80: (PC, 1, "service body vtable"),
    0x644AE98: (PC, 1, "string body vtable"), 0x6450450: (PC, 1, "body extractor vtable"),
    0x64503C0: (PC, 2, "resume location"), 0x64503D8: (PC, 2, "resume location"),
    0x64503F0: (PC, 2, "resume location"), 0x6450408: (PC, 2, "resume location"),
    0x6450420: (PC, 2, "resume location"), 0x6450438: (PC, 2, "resume location"),
    0x6452F98: (PC, 2, "resume location"),
    0x6451228: (PC, 1, "lazy timer init vtable"), 0x6451250: (PC, 1, "lazy timer location"),
    0x64DF480: (GOT, 4, "malloc"), 0x64DF490: (GOT, 4, "handle_alloc_error"),
    0x64DF4A0: (GOT, 11, "sdallocx"), 0x64DF4C0: (GOT, 15, "panic_in_cleanup"),
    0x64DF508: (GOT, 15, "memcpy"), 0x64DF9F0: (GOT, 1, "Once::call"),
    0x64DFCF8: (GOT, 1, "extension rejection response"), 0x64DFDB8: (GOT, 1, "Arc::drop_slow, driver B"),
    0x64DFDC8: (GOT, 1, "Arc::drop_slow, driver A"), 0x64E0990: (GOT, 1, "calendar clock"),
    0x64E1030: (GOT, 1, "record timer"), 0x64E1360: (GOT, 7, "resumed after panic"),
    0x64E1368: (GOT, 7, "resumed after completion"), 0x64E72F0: (GOT, 8, "Arc::drop_slow, owner"),
    0x64E8910: (GOT, 1, "JSON rejection response"), 0x64E8918: (GOT, 1, "clone request"),
    0x64E8920: (GOT, 3, "request timer"), 0x64E8928: (GOT, 1, "request name"),
    0x64E8930: (GOT, 1, "encode reply"),
}
# The futures' own destructors and helpers that batch 9 matched, reached here by direct call or import slot.
BATCH_9 = {"drop request, encoding path": 0x26B1890, "drop delay": 0x2DD6E70, "drop run": 0x2DE05E0,
           "drop logged": 0x2DE0FD0, "drop handle_request": 0x2DE1540, "drop body extractor": 0x2DEE600,
           "drop handler call": 0x2DF63C0, "drop answer": 0x2DFC510, "drop request": 0x2DFC630}
CONSTANTS = {0x450170: 16, 0x451210: 16, 0x458D50: 8, 0x459010: 8}
JUMPS, WEIGHTS, REQUESTS = 0x616438, 0x618238, 55


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Object:
    """Sections and relocations of one relocatable ELF file."""

    def __init__(self, raw):
        shoff, = struct.unpack_from("<Q", raw, 40)
        count, names = struct.unpack_from("<HH", raw, 60)
        rows = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + 64 * i) for i in range(count)]

        def text(at):
            return raw[at:raw.index(b"\0", at)].decode()

        self.sections = [(text(rows[names][4] + r[0]), raw[r[4]:r[4] + r[5]] if r[1] != 8 else b"") for r in rows]
        self.relocations = {r[7]: sorted(struct.iter_unpack("<QQq", raw[r[4]:r[4] + r[5]]))
                            for r in rows if r[1] == 4}

    def section(self, name):
        found = [(i, data) for i, (n, data) in enumerate(self.sections) if n == name]
        require(len(found) == 1, f"one section {name}")
        return found[0]


def uleb(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        value, shift, at = value | (byte & 127) << shift, shift + 7, at + 1
        if byte < 128:
            return value, at


def call_sites(data):
    """Landing-pad table: [start, length, pad, action] per call site, relative to the function."""
    require(data[0] == 0xFF and data[2 if data[1] == 0xFF else 0] in (1, 0xFF), "landing-pad table header")
    at = 2
    if data[1] != 0xFF:
        _, at = uleb(data, at)
    require(data[at] == 1, "call-site encoding")
    size, at = uleb(data, at + 1)
    end, rows = at + size, []
    while at < end:
        row = []
        for _ in range(4):
            value, at = uleb(data, at)
            row.append(value)
        rows.append(row)
    require(at == end, "call-site table size")
    return rows


def node_call_sites(node):
    row = next(r for r in eh_frame_records(node.data)[1] if r["start"] == START)
    return call_sites(node.read(row["lsda"], 4096))


def build(target_dir):
    # Cargo caps lints for registry crates only; http 0.2.12 is vendored unmodified and needs the same cap.
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), RUSTFLAGS="--cap-lints=allow")
    for pattern in ("my*", "libmy*"):
        for old in (target_dir / "release/deps").glob(pattern):
            old.unlink()
    for source in SOURCES:
        if source.endswith(".rs"):
            (HERE / source).touch()
    subprocess.run(BUILD, cwd=HERE / "harness", env=env, check=True)
    found = []
    for path in sorted((target_dir / "release/deps").glob("mybin-*.o")):
        raw = path.read_bytes()
        if raw[:4] == b"\x7fELF":
            found += [(raw, names[0], bytes(code), rows) for names, code, rows in object_functions(raw)
                      if re.fullmatch(SYMBOL, names[0])]
    require(len(found) == 1, "one rebuilt handler body")
    return found[0]


def generate(node, target_dir):
    raw, symbol, code, rows = build(target_dir)
    target = node.read(START, END - START)
    require(len(code) == len(target), "length")
    relocations = [{"offset": o, "kind": k, "addend": a, "width": 4} for o, k, a in rows]
    result = compare(code, target, relocations)
    require(result["relocation_qualified"], "bytes differ outside relocations")
    obj = Object(raw)
    index, table = obj.section(".rodata." + symbol)
    starts = table_starts(relocations, target)
    jumps = [addend - offset + max(s for s in starts if s <= offset)
             for offset, _, addend in obj.relocations[index]]
    require(len(jumps) * 4 == len(table), "jump tables hold only code offsets")
    constants = {}
    for (offset, _, _), name in zip(rows, batch9.relocation_symbols(raw, symbol, {})):
        address = linked(target, {"offset": offset, "addend": dict((o, a) for o, _, a in rows)[offset]})
        if address in CONSTANTS:
            constants[f"{address:#x}"] = local_bytes(raw, name, CONSTANTS[address]).hex()
    weights = obj.section(next(n for n, _ in obj.sections if n.startswith(".rodata..Lswitch.table." + symbol)))[1]
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    doc = {"work_item": HERE.name, "component": "info-api", "target": {"path": NODE, "sha256": SHA},
           "rustc": version, "build": BUILD, "bodies_sha256": sha(code),
           "sources": {p: sha((HERE / p).read_bytes()) for p in SOURCES},
           "records": [{
               "id": f"node115-info-api-i3921-{START:x}", "start": START, "end": END, "symbol": "request handler body",
               "rebuilt_symbol": batch9.numbered(symbol, {}), "source_offset": 0, "target_sha256": sha(target),
               "source_body_sha256": sha(code), "relocations": relocations,
               "relocation_symbols": batch9.relocation_symbols(raw, symbol, {}),
               "comparison": {k: result[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes", "raw_equal",
                                                     "relocation_qualified")},
               "jump_tables": jumps, "constants": dict(sorted(constants.items())),
               "weights": list(struct.unpack(f"<{len(weights) // 8}Q", weights)),
               "call_sites": call_sites(obj.section(".gcc_except_table." + symbol)[1])}]}
    return doc, code


def local_bytes(raw, name, size):
    """Bytes behind a local constant symbol."""
    obj = Object(raw)
    for index, (section, data) in enumerate(obj.sections):
        if section == ".strtab":
            strings = data
        if section == ".symtab":
            table = data
    rows = [r for r in struct.iter_unpack("<IBBHQQ", table)
            if strings[r[0]:strings.index(b"\0", r[0])].decode() == name]
    require(len(rows) == 1, f"one symbol {name}")
    return obj.sections[rows[0][3]][1][rows[0][4]:rows[0][4] + size]


def linked(target, row):
    return START + row["offset"] - row["addend"] + struct.unpack_from("<i", target, row["offset"])[0]


def check(doc, blob, node):
    require(doc["target"] == {"path": NODE, "sha256": SHA}, "target identity")
    require(sha(blob) == doc["bodies_sha256"], "bodies digest")
    require(doc["sources"] == {p: sha((HERE / p).read_bytes()) for p in SOURCES}, "source digests")
    require(len(doc["records"]) == 1, "one record")
    row = doc["records"][0]
    require((row["start"], row["end"], row["source_offset"]) == (START, END, 0), "claimed FDE")
    require(node.fdes.get(START) == END, "FDE bounds")
    target = node.read(START, END - START)
    require(sha(target) == row["target_sha256"] and sha(blob) == row["source_body_sha256"], "body digest")
    result = compare(blob, target, row["relocations"])
    require(result["relocation_qualified"], "bytes differ outside relocations")
    require(all(result[k] == v for k, v in row["comparison"].items()), "recorded comparison")
    addresses = [linked(target, r) for r in row["relocations"]]
    require(len(row["relocation_symbols"]) == len(addresses), "symbol count")
    uses = {}
    for address, relocation in zip(addresses, row["relocations"]):
        uses.setdefault((address, relocation["kind"]), []).append(address)
    require({k: len(v) for k, v in uses.items()} == {(a, d[0]): d[1] for a, d in DESTINATIONS.items()}, "destinations")
    # One rebuilt symbol per linked address and one address per symbol.
    pairs = set(zip(row["relocation_symbols"], addresses))
    require(len(pairs) == len({s for s, _ in pairs}) == len({a for _, a in pairs}) == len(DESTINATIONS),
            "symbol identity")
    require(all(DESTINATIONS[a][2] == n == k for n, a in BATCH_9.items()
                for k, w in batch9.FUNCTIONS.items() if w[0] == a), "batch 9 destinations")
    count = len(row["jump_tables"])
    entries = struct.unpack(f"<{count}i", node.read(JUMPS, 4 * count))
    require(all(0 <= e < END - START for e in row["jump_tables"]), "jump targets inside the body")
    # An entry is relative to the start of its own table.
    starts = table_starts(row["relocations"], target)
    require([JUMPS + max(s for s in starts if s <= 4 * i) + entry - START for i, entry in enumerate(entries)]
            == row["jump_tables"], "jump tables")
    require({int(a, 16): bytes.fromhex(b) for a, b in row["constants"].items()} ==
            {a: node.read(a, size) for a, size in CONSTANTS.items()}, "constants")
    require(row["weights"] == list(struct.unpack(f"<{REQUESTS}Q", node.read(WEIGHTS, 8 * REQUESTS))), "weights")
    require(row["call_sites"] == node_call_sites(node), "landing pads")


def table_starts(relocations, target):
    """Offsets of the jump tables in their section, from the instructions that load them."""
    starts = sorted({r["addend"] + 4 for r in relocations if linked(target, r) == JUMPS})
    require(len(starts) == 7 and starts[0] == 0, "seven jump tables")
    return starts


def controls(doc, blob, node):
    def edit(change):
        bad = copy.deepcopy(doc)
        change(bad, bad["records"][0])
        return bad, blob

    def rehashed():
        bad, data = copy.deepcopy(doc), bytes([blob[0] ^ 1]) + blob[1:]
        bad["bodies_sha256"] = bad["records"][0]["source_body_sha256"] = sha(data)
        return bad, data

    target = node.read(START, END - START)
    addresses = [linked(target, r) for r in doc["records"][0]["relocations"]]

    def rename(address, other=None):
        def change(_, row):
            names = row["relocation_symbols"]
            names[addresses.index(address)] = names[addresses.index(other)] if other else "other symbol"
        return change

    def shift(key, at, inner=None):
        def change(_, row):
            if inner is None:
                row[key][at] += 1
            else:
                row[key][at][inner] += 1
        return change

    padded = next(i for i, r in enumerate(doc["records"][0]["call_sites"]) if r[2])
    cases = {
        "target digest": edit(lambda d, r: d["target"].update(sha256="0" * 64)),
        "flipped body": (doc, bytes([blob[0] ^ 1]) + blob[1:]),
        "rehashed instruction change": rehashed(),
        "dropped relocation": edit(lambda d, r: r["relocations"].pop()),
        "moved relocation": edit(lambda d, r: r["relocations"][0].update(offset=1)),
        "changed relocation kind": edit(lambda d, r: r["relocations"][0].update(kind=CALL + GOT)),
        "shortened extent": edit(lambda d, r: r.update(end=END - 1)),
        "changed source": edit(lambda d, r: d["sources"].update({SOURCES[-1]: "0" * 64})),
        "missing record": edit(lambda d, r: d["records"].pop()),
        "separate request destructor": edit(rename(0x2DFC630)),
        "one symbol for both request destructors": edit(rename(0x2DFC630, 0x26B1890)),
        "one symbol for both driver destructors": edit(rename(0x64DFDB8, 0x64DFDC8)),
        "changed jump-table entry": edit(shift("jump_tables", 0)),
        "changed weight": edit(shift("weights", 54)),
        "changed constant": edit(lambda d, r: r["constants"].update({"0x459010": "00" * 8})),
        "changed landing pad": edit(shift("call_sites", padded, 2)),
        "dropped call site": edit(lambda d, r: r["call_sites"].pop()),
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
    parser.add_argument("--target-dir", type=Path, default=ROOT / "work/target/info-api-batch-10")
    args = parser.parse_args()
    node = Node()
    if args.generate:
        doc, body = generate(node, args.target_dir)
        (HERE / "bodies.bin").write_bytes(body)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
    body = (HERE / "bodies.bin").read_bytes()
    check(doc, body, node)
    if args.rebuild:
        require(generate(node, args.target_dir) == (doc, body), "rebuild differs from the record")
        print("rebuild: identical body and record")
    if args.self_test:
        print(f"{controls(doc, body, node)} negative controls rejected")
    row = doc["records"][0]
    result = row["comparison"]
    print(f"PASS: 1 FDE, {result['bytes']} B compared, {result['raw_equal_bytes']} raw-equal, "
          f"{result['relocation_bytes']} relocation bytes, 0 other differences; "
          f"{len(row['relocations'])} relocations, {len(DESTINATIONS)} destinations, "
          f"{len(row['jump_tables'])} jump-table entries, {len(row['call_sites'])} call sites")


if __name__ == "__main__":
    main()
