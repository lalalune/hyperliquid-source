#!/usr/bin/env python3
"""Compare rustc output with the #115 info service body. Static; runs no node code."""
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
# Batch 10 compares the caller of this body; its ELF and landing-pad readers are reused.
_spec = importlib.util.spec_from_file_location(
    "info_api_batch_10", HERE.parent / "RE-015-node115-info-api-identity-batch-10/verify.py")
batch10 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch10)
batch9, compare, object_functions = batch10.batch9, batch10.compare, batch10.object_functions

NODE, SHA, BUILD = batch10.NODE, batch10.SHA, batch10.BUILD
Node, require, sha = batch10.Node, batch10.require, batch10.sha
START, END = 0x29738E0, 0x2977559
SOURCES = ["harness/Cargo.lock", "harness/Cargo.toml", *(
    f"harness/{name}" for crate, files in (
        ("mybin", ["main"]), ("myinner", ["error", "lib", "types"]), ("mylib", ["lib"]))
    for name in (f"{crate}/Cargo.toml", *(f"{crate}/src/{file}.rs" for file in files)))]
SYMBOL = r"_ZN5mylib7Service6handle28_\$u7b\$\$u7b\$closure\$u7d\$\$u7d\$17h[0-9a-f]{16}E"
CALL, PC, GOT = 4, 2, 9
# Every linked destination outside the future vtables: address -> (kind, uses, rebuilt symbol, meaning).
DESTINATIONS = {
    0x43596F: (PC, 1, "Lanon", "message: not from localhost"), 0x43B857: (PC, 1, "Lanon", "message: one value"),
    0x452990: (PC, 1, "LCPI", "constant"), 0x453120: (PC, 1, "LCPI", "constant"),
    0x5FFF80: (PC, 2, "Service6handle", "jump tables"), 0x601891: (PC, 1, "Lanon", "outcome_meta_read"),
    0x2600610: (PC, 1, "Limited", "bounded text formatter"),
    0x2968330: (CALL, 1, "12margin_table", "checked text and id"),
    0x29683D0: (CALL, 3, "Service", "checked text"),
    0x29691A0: (CALL, 2, "7auction", "poll auction"), 0x2969340: (CALL, 1, "small_vault_summaries", "poll vaults"),
    0x29698D0: (CALL, 1, "8combined", "poll settled outcome"), 0x2969E50: (CALL, 1, "9user_role", "poll user role"),
    0x297C660: (CALL, 1, "9spot_meta", "query by flag"), 0x297C6E0: (CALL, 3, "Service", "query by number"),
    0x297C770: (CALL, 2, "Service", "query by user and flag"), 0x297C800: (CALL, 10, "Service", "query without argument"),
    0x297C880: (CALL, 17, "Service", "query by user"), 0x297C910: (CALL, 1, "15max_builder_fee", "query by two users"),
    0x297C9C0: (CALL, 1, "16settled_question", "query by number and flag"),
    0x297CA50: (CALL, 1, "13file_snapshot", "save snapshot"), 0x297CB10: (CALL, 5, "Service", "query by user and dex"),
    0x297CBC0: (CALL, 3, "Service", "query by dex"), 0x29D2AF0: (CALL, 1, "5track", "tracked lock read"),
    0x29E1400: (CALL, 1, "Question", "drop question"), 0x29E1C90: (CALL, 96, "Future", "drop boxed query"),
    0x29E9B80: (CALL, 2, "user_role", "drop user role"), 0x29E9C80: (CALL, 4, "auction", "drop auction"),
    0x29E9E00: (CALL, 2, "small_vault_summaries", "drop vaults"), 0x29EA1E0: (CALL, 2, "combined", "drop settled outcome"),
    0x29EED70: (CALL, 2, "InfoRequest", "drop request"), 0x63F0A50: (CALL, 1, "_Unwind_Resume", "resume unwinding"),
    0x6441EA0: (PC, 1, "Lanon", "log location"), 0x6441EB8: (PC, 1, "Lanon", "lock location"),
    0x6441ED0: (PC, 2, "Lanon", "resume location"),
    0x64DF4A0: (GOT, 9, "sdallocx", "sdallocx"), 0x64DF4C0: (GOT, 1, "panic_in_cleanup", "panic_in_cleanup"),
    0x64DF508: (GOT, 5, "memcpy", "memcpy"), 0x64E0B18: (GOT, 1, "3log", "write log line"),
    0x64E1360: (GOT, 1, "resumed_panic", "resumed after panic"), 0x64E1368: (GOT, 1, "fn_resumed", "resumed after completion"),
    0x64E1F78: (GOT, 1, "IpAddr", "IpAddr formatter"), 0x64E6D80: (GOT, 1, "max_market_order_ntls", "max market order"),
}
VTABLES = 48
JUMPS, TABLES = 0x5FFF80, [0, 224]
# Contents behind local symbols: address -> size.
CONSTANTS = {0x43596F: 72, 0x43B857: 2, 0x452990: 16, 0x453120: 16, 0x601891: 17}


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def linked(target, row):
    return START + row["offset"] - row["addend"] + struct.unpack_from("<i", target, row["offset"])[0]


def destinations(raw, symbol):
    """Section bytes behind each relocation of the body that names a symbol of the same object."""
    obj = batch10.Object(raw)
    strings = next(data for name, data in obj.sections if name == ".strtab")
    table = next(data for name, data in obj.sections if name == ".symtab")
    symbols = list(struct.iter_unpack("<IBBHQQ", table))
    index, _ = obj.section(".text." + symbol)
    found = []
    for _, info, _ in obj.relocations[index]:
        name, _, _, section, value, _ = symbols[info >> 32]
        local = 0 < section < len(obj.sections)
        found.append((strings[name:strings.index(b"\0", name)].decode(),
                      obj.sections[section][1][value:] if local else b""))
    return found


def build(target_dir):
    # Cargo caps lints for registry crates only; the vendored ones need the same cap.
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
    require(len(found) == 1, "one rebuilt service body")
    return found[0]


def generate(node, target_dir):
    raw, symbol, code, rows = build(target_dir)
    target = node.read(START, END - START)
    require(len(code) == len(target), "length")
    relocations = [{"offset": o, "kind": k, "addend": a, "width": 4} for o, k, a in rows]
    result = compare(code, target, relocations)
    require(result["relocation_qualified"], "bytes differ outside relocations")
    obj = batch10.Object(raw)
    index, table = obj.section(".rodata." + symbol)
    jumps = [addend - offset + max(s for s in TABLES if s <= offset)
             for offset, _, addend in obj.relocations[index]]
    require(len(jumps) * 4 == len(table), "jump tables hold only code offsets")
    constants, vtables = {}, {}
    for row, (name, data) in zip(relocations, destinations(raw, symbol)):
        address = linked(target, row)
        if address in CONSTANTS:
            constants[f"{address:#x}"] = data[:CONSTANTS[address]].hex()
        elif address not in DESTINATIONS:
            vtables[f"{address:#x}"] = list(struct.unpack_from("<QQ", data, 8))
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    doc = {"work_item": HERE.name, "component": "info-api", "target": {"path": NODE, "sha256": SHA},
           "rustc": version, "build": BUILD, "bodies_sha256": sha(code),
           "sources": {p: sha((HERE / p).read_bytes()) for p in SOURCES},
           "records": [{
               "id": f"node115-info-api-i3921-{START:x}", "start": START, "end": END, "symbol": "info service body",
               "rebuilt_symbol": batch9.numbered(symbol, {}), "source_offset": 0, "target_sha256": sha(target),
               "source_body_sha256": sha(code), "relocations": relocations,
               "relocation_symbols": batch9.relocation_symbols(raw, symbol, {}),
               "comparison": {k: result[k] for k in ("bytes", "raw_equal_bytes", "relocation_bytes", "raw_equal",
                                                     "relocation_qualified")},
               "jump_tables": jumps, "constants": dict(sorted(constants.items())),
               "vtables": dict(sorted(vtables.items())),
               "call_sites": batch10.call_sites(obj.section(".gcc_except_table." + symbol)[1])}]}
    return doc, code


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
    uses, vtables = {}, set()
    for address, relocation, name in zip(addresses, row["relocations"], row["relocation_symbols"]):
        if address in DESTINATIONS:
            uses[address, relocation["kind"]] = uses.get((address, relocation["kind"]), 0) + 1
            require(DESTINATIONS[address][2] in name, f"symbol for {DESTINATIONS[address][3]}")
        else:
            require(relocation["kind"] == PC and address not in vtables, "one use per vtable")
            vtables.add(address)
    require(uses == {(a, d[0]): d[1] for a, d in DESTINATIONS.items()}, "destinations")
    # One rebuilt symbol per linked address and one address per symbol.
    pairs = set(zip(row["relocation_symbols"], addresses))
    require(len(pairs) == len({s for s, _ in pairs}) == len({a for _, a in pairs}) == len(DESTINATIONS) + VTABLES,
            "symbol identity")
    # Size and alignment of every boxed future, by vtable.
    require(len(vtables) == VTABLES and {int(a, 16): tuple(v) for a, v in row["vtables"].items()} ==
            {a: struct.unpack("<QQ", node.read(a + 8, 16)) for a in vtables}, "future vtables")
    # An entry is relative to the start of its own table.
    entries = struct.unpack(f"<{len(row['jump_tables'])}i", node.read(JUMPS, 4 * len(row["jump_tables"])))
    require(sorted({r["addend"] + 4 for r, a in zip(row["relocations"], addresses) if a == JUMPS}) == TABLES,
            "two jump tables")
    require([JUMPS + max(s for s in TABLES if s <= 4 * i) + entry - START for i, entry in enumerate(entries)]
            == row["jump_tables"], "jump tables")
    require({int(a, 16): bytes.fromhex(b) for a, b in row["constants"].items()} ==
            {a: node.read(a, size) for a, size in CONSTANTS.items()}, "constants")
    frame = next(r for r in batch10.eh_frame_records(node.data)[1] if r["start"] == START)
    require(row["call_sites"] == batch10.call_sites(node.read(frame["lsda"], 4096)), "landing pads")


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

    def rename(address, other):
        def change(_, row):
            names = row["relocation_symbols"]
            name = names[addresses.index(other)]
            row["relocation_symbols"] = [name if a == address else n for a, n in zip(addresses, names)]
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
        "one symbol for both dex query families": edit(rename(0x29683D0, 0x297CBC0)),
        "one symbol for both one-number and no-argument queries": edit(rename(0x297C6E0, 0x297C800)),
        "one symbol for two vtables": edit(rename(0x6441A28, 0x6441A48)),
        "changed future size": edit(shift("vtables", "0x6443030", 0)),
        "changed state jump": edit(shift("jump_tables", 0)),
        "changed request jump": edit(shift("jump_tables", TABLES[1] // 4)),
        "changed constant": edit(lambda d, r: r["constants"].update({"0x601891": "00" * 17})),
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
    parser.add_argument("--target-dir", type=Path, default=ROOT / "work/target/info-api-batch-11")
    args = parser.parse_args()
    node = Node()
    if args.generate:
        doc, body = generate(node, args.target_dir)
        (HERE / "bodies.bin").write_bytes(body)
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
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
          f"{len(row['relocations'])} relocations, {len(DESTINATIONS) + VTABLES} destinations, "
          f"{len(row['jump_tables'])} jump-table entries, {len(row['call_sites'])} call sites")


if __name__ == "__main__":
    main()
