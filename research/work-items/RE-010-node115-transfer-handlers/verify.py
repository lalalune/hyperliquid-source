#!/usr/bin/env python3
"""RE-010. Six transfer arms, decoding and the shared key collector."""
import argparse
import csv
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SWITCH = HERE.parent / "RE-010-node115-dispatch-switches"
BASE = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
SRC = ROOT / "src/action-dispatch/src"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_115", SWITCH / "verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require

FLAGS = ["--edition", "2021", "-Copt-level=3", "-Coverflow-checks=yes"]
BIN = ["--crate-type", "bin", "--crate-name", "ad_val_ref", "--emit=obj",
       "-Ccodegen-units=16", "-Clto=thin"]
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "ad_val_ref"]
FAMILIES = {
    "set": (0x451e890, "rust-alloc", "BTreeSet", "9from_iter17h"),
    "vector": (0x3dd26a0, "rust-alloc", "SpecFromIter", "9from_iter17h"),
    "build": (0x38fff00, "rust-alloc", "BTreeMap", "27bulk_build_from_sorted_iter17h"),
    "insert": (0x43632b0, "rust-core", "smallsort", "11insert_tail17h"),
    "push": (0x3585cf0, "rust-alloc", "btree6append", "9bulk_push17h"),
}
TABLES = {"insert": (0x7c9ce0, 4), "push": (0x797be8, 1)}
SLOTS = {
    0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df498: 0x141e264,
    0x64df4a0: 0x635de30, 0x64df730: 0x1680e60, 0x64df830: 0x1680c10,
    0x64e4e10: 0x36ef540, 0x64e0b88: 0x150d640, 0x64e0b90: 0x5c4dab0,
    0x64e4e60: 0x43099f0, 0x64e6468: 0x421e9d0, 0x64e7b78: 0x3c4a730,
    0x64e50f8: 0x46dbba0, 0x64e5100: 0x446ad60, 0x64e95c0: 0x5c44210,
    0x64e0048: 0x16876b0,
}
IMPORTS = {0x64df508: b"memcpy", 0x64df568: b"memmove"}


def inputs():
    checks = (SRC / "checks.rs").read_text()
    types = checks[checks.index("#[derive(", checks.index("pub const MISSING_USER")):
                   checks.index(";", checks.index("pub type Selection ="))+1]
    transfers = (SRC / "transfers.rs").read_text()
    keys = transfers[transfers.index("#[inline]"):transfers.index("#[derive(Clone, Debug")]
    return {"types.rs": types.encode(), "keys.rs": keys.encode(),
            "up.rs": (HERE / "up.rs").read_bytes(), "main.rs": (HERE / "roots.rs").read_bytes()}


def extract(obj, found):
    for symbol, section_id, value, size in obj.functions:
        for name, (_, _, part, suffix) in FAMILIES.items():
            if part not in symbol or suffix not in symbol:
                continue
            section = obj.sections[section_id]["name"]
            code = obj.data[section]
            require(section == ".text." + symbol and value == 0 and size == len(code), "extent")
            rel = [dict(offset=off, width=4, kind=kind, addend=addend, symbol=label)
                   for off, kind, label, addend in obj.relocations(section)]
            extras = {}
            if name in TABLES:
                table = ".rodata." + symbol
                require(obj.data[table] == bytes(TABLES[name][1]*20), "zero table")
                jumps = []
                for pos, kind, ref, addend in obj.relocations(table):
                    require((pos, kind, ref) == (4*len(jumps), 2, section), "jump relocation")
                    jumps.append(addend)
                extras["table_addends"] = jumps
            if name == "push":
                data = {}
                for r in rel:
                    label = r["symbol"]
                    if r["kind"] != 2 or label == ".rodata." + symbol:
                        continue
                    if label in obj.data:
                        blob = obj.data[label]
                    else:
                        (_, idx, off, length), = [x for x in obj.symbols if x[0] == label]
                        sec = obj.sections[idx]["name"]
                        blob = obj.data[sec][off:off+length]
                    item = {"bytes": blob.hex()}
                    if label.startswith(".data.rel.ro."):
                        require(list(obj.relocations(label)) == [(0, 1, ".rodata.str1.1", 0)],
                                "location source pointer")
                        item["path"] = obj.data[".rodata.str1.1"][:struct.unpack_from("<Q", blob, 8)[0]].decode()
                    data[label] = item
                extras["data"] = data
            require(name not in found, "duplicate instantiation")
            found[name] = symbol, code, rel, extras


def compile_keys(deps):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    if deps is None:
        dest = work / HERE.name / "target"
        env = dict(os.environ, CARGO_TARGET_DIR=str(dest))
        env.setdefault("CARGO_BUILD_JOBS", "2")
        subprocess.run(CARGO, cwd=BASE, env=env, check=True)
        deps = dest / "release/deps"
    deps = deps.resolve()
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    rustc = ["rustc", "+1.95.0", *FLAGS]
    with tempfile.TemporaryDirectory(dir=work) as temp:
        out = Path(temp)
        for name, blob in inputs().items():
            (out / name).write_bytes(blob)
        subprocess.run([*rustc, "--crate-type=rlib", "--crate-name", "up", "up.rs"],
                       cwd=out, check=True)
        subprocess.run([*rustc, *BIN, "--extern", "up=libup.rlib", "-L", f"dependency={deps}",
                        "--extern", f"tikv_jemallocator={alloc}", "main.rs"], cwd=out, check=True)
        found = {}
        for path in sorted(out.glob("ad_val_ref.ad_val_ref.*.rcgu.o")):
            extract(d.Object(path.read_bytes()), found)
        require(found.keys() == FAMILIES.keys(), "missing keys")
        return found


def expected(name):
    malloc = ("_rjem_malloc", 9, 0x64df480)
    free = ("_rjem_sdallocx", 9, 0x64df4a0)
    oom = ("handle_alloc_error", 9, 0x64df490)
    unwind = ("_Unwind_Resume", 4, 0x63f0a50)
    if name == "set":
        return [("SpecFromIter", 4, 0x3dd26a0), ("bulk_build", 4, 0x38fff00), free,
                ("insert_tail", 4, 0x43632b0), ("driftsort_main", 9, 0x64e4e10), free, unwind]
    if name == "vector":
        return [malloc, ("do_reserve_and_handle", 4, 0x43bd910),
                ("handle_error", 9, 0x64df498), free, unwind]
    if name == "build":
        return [malloc, ("bulk_push", 4, 0x3585cf0), oom, free, unwind]
    base = TABLES[name][0]
    if name == "insert":
        return [(".rodata.", 2, base + off) for off in (0, 60, 20, 40)]
    table = (".rodata.", 2, base)
    panic = ("panicking5panic", 9, 0x64df730)
    moves = [("memmove", 9, 0x64df568), ("memcpy", 9, 0x64df508)]
    return ([table, malloc, malloc, malloc, table, table, free] + moves * 2 +
            [oom, (".Lanon.", 2, 0x797cfc), (".data.rel.ro.", 2, 0x6465038), panic,
             (".Lanon.", 2, 0x797ed4), (".data.rel.ro.", 2, 0x64651a0), panic,
             oom, (".Lanon.", 2, 0x4585c0), (".data.rel.ro.", 2, 0x64650b0), panic,
             oom, (".data.rel.ro.", 2, 0x64650c8), ("unwrap_failed", 9, 0x64df830),
             free, free, unwind])


def check(name, body, target, rel, bindings):
    start = FAMILIES[name][0]
    require(len(body) == len(target), "wrong extent")
    linked = {}
    for ins in d.decode(target, start).values():
        if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            kind = 2 if ins.mnemonic == "lea" else 9 if ins.bytes[:2] == b"\xff\x15" else 4
            linked[ins.address + ins.size - 4 - start] = (kind, d.dest(ins))
    wanted = expected(name)
    require(len(linked) == len(wanted) == len(rel), "operand count")
    for field, (marker, kind, address) in zip(rel, wanted, strict=True):
        if kind == 4 and address in [r[0] for r in FAMILIES.values()]:
            require(bindings.get(field["symbol"]) == address, "collector symbol")
        pos, label = field["offset"], field["symbol"]
        addend = -4
        if name == "insert":
            addend += address - TABLES[name][0]
        require(marker in label and field["width"] == 4 and field["kind"] == kind
                and field["addend"] == addend and body[pos:pos+4] == bytes(4), "object relocation")
        require(linked.get(pos) == (kind, address), "linked operand")
        base = address - (addend + 4)
        require(bindings.setdefault(label, base) == base, "inconsistent symbol")
    metrics = d.compare(body, target, rel)
    require(metrics["relocation_qualified"], "non-relocation difference")
    return metrics


def check_table(name, body, raw, addends):
    count = TABLES[name][1] * 5
    require(len(addends) == count and len(raw) == 4*count, "table extent")
    decoded = d.decode(body, 0)
    destinations = [a - 4*(i % 5) for i, a in enumerate(addends)]
    # Each five-entry table has its own base. The PC32 addend includes
    # the position within this table. Linked entries are table-relative.
    offsets = [TABLES[name][0] + 20*(i // 5) + delta - FAMILIES[name][0]
               for i, delta in enumerate(struct.unpack(f"<{count}i", raw))]
    require(destinations == offsets and all(off in decoded for off in offsets), "jump target")
    return destinations


def check_data(image, relative, extras, bindings):
    require(len(extras) == 7, "assertion record count")
    for label, item in extras.items():
        data = bytes.fromhex(item["bytes"])
        va = bindings[label]
        off = image.offset(va)
        require(image.blob[off:off+len(data)] == data, "assertion bytes")
        if "path" in item:
            path = item["path"].encode()
            off = image.offset(relative[va])
            require(len(path) == struct.unpack_from("<Q", data, 8)[0] and
                    image.blob[off:off+len(path)] == path, "allocator source location")


def check_slots(image, relative):
    for slot, target in SLOTS.items():
        require(relative.get(slot) == target, "wrong relative slot")
    seen = set()
    for pos, kind, addend, symbol in image.relocations():
        if pos in IMPORTS:
            require(kind == 6 and addend == 0, "GLOB_DAT")
            sym = image.named[".dynsym"]["offset"] + symbol*24
            off = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, sym)[0]
            require(image.blob[off:off+8].split(b"\0")[0] == IMPORTS[pos], "wrong import")
            seen.add(pos)
    require(seen == IMPORTS.keys(), "missing import")
    return {hex(s): hex(v) for s, v in SLOTS.items()} | {hex(s): v.decode() for s, v in IMPORTS.items()}


def sites():
    groups = {}
    rows = csv.DictReader((HERE / "sites.tsv").read_text().splitlines(), delimiter="\t")
    for row in rows:
        group = groups.setdefault(int(row["fde"], 0), {})
        at = int(row["address"], 0)
        require(at not in group, "duplicate instruction")
        group[at] = row["instruction"]
    return groups


def check_sites(start, body, group):
    ops = d.decode(body, start)
    for addr, text in group.items():
        ins = ops[addr]
        require(f"{ins.mnemonic} {ins.op_str}".strip() == text, "transfer instruction")
    return ops


ROUTES = {
    29: (0x2c09980, 0x245b750, 0x2c00460),
    40: (0x2c17dc0, 0x2457b20, 0x2bfb080),
    57: (0x2c10d70, 0x283ca00, 0x2bfd360),
    69: (0x2c1a930, 0x246ce50, 0x2c36330),
    71: (0x2c0c520, 0x2c33690, 0x2c343b0),
    81: (0x2c0fdb0, 0x2c33240, 0x2c36330),
}


def handlers(image):
    prior = csv.DictReader((SWITCH / "arms.tsv").read_text().splitlines(), delimiter="\t")
    entry = {(r["switch"], int(r["index"])): r for r in prior}
    bodies = {}
    routes = {}
    groups = sites()
    for index, (central, inner, sink) in ROUTES.items():
        for kind, va in [("central", central), ("direct", inner)]:
            row = entry[kind, index]
            at = int(row["call_va"], 0)
            pos = image.offset(at)
            ins = d.decode(image.blob[pos:pos+5], at)[at]
            require(ins.mnemonic == "call" and d.dest(ins) == va == int(row["callee_va"], 0),
                    "switch call")
        selector = 0x2c36940 if index in (69, 81) else 0x451e890
        routes[index] = [selector, 0x2c202b0, 0x2c206b0, inner]
        for dest in (*routes[index], sink):
            image.exact_fde(dest)
        groups[central] = {}
    instructions = {}
    for start, group in groups.items():
        _, end = image.exact_fde(start)
        pos = image.offset(start)
        body = image.blob[pos:pos+end-start]
        ops = check_sites(start, body, group)
        instructions.update(ops)
        calls = {hex(i.address): d.dest(i) for i in ops.values()
                 if i.mnemonic == "call" and i.bytes[0] == 0xe8}
        bodies[hex(start)] = dict(end=end, file_offset=pos, sha256=d.digest(body), direct_calls=calls)
    for i, (central, inner, sink) in ROUTES.items():
        calls = bodies[hex(central)]["direct_calls"].values()
        require([a for a in calls if a in routes[i]] == routes[i], "selector and handler sequence")
        require(sink in bodies[hex(inner)]["direct_calls"].values(), "handler sink")
    for at, slot in [(0x245b7ca, 0x64e0b88), (0x2c3636d, 0x64e0b88), (0x2c363ce, 0x64e0b88),
                     (0x150d801, 0x64e0b90), (0x2c364b0, 0x64e7b78), (0x3c4a752, 0x64e4e60),
                     (0x3c4a7be, 0x64e6468), (0x2c004e9, 0x64e4e60), (0x2c0053e, 0x64e6468),
                     (0x4309a0f, 0x64e95c0), (0x4309a48, 0x64e0048), (0x2c3696a, 0x64e5100),
                     (0x2c36994, 0x64e5100), (0x2c36a55, 0x64e50f8), (0x2c36483, 0x64e50f8),
                     (0x2c364f8, 0x64e5100), (0x2c36539, 0x64e5100)]:
        require(d.dest(instructions[at]) == slot, "transfer call slot")
    for at, va, value in [(0x150d73c, 0x9400ac, b"0x"), (0x3c4a779, 0x4553c0, bytes(16))]:
        ins = instructions[at]
        linked = at + ins.size + struct.unpack_from("<i", ins.bytes, ins.size - 4)[0]
        pos = image.offset(va)
        require(va == linked and image.blob[pos:pos+len(value)] == value, "literal")
    return dict(bodies=bodies, paths=routes, site_count=sum(map(len, groups.values())),
                sites_sha256=d.digest((HERE / "sites.tsv").read_bytes()),
                transfers_sha256=d.digest((SRC / "transfers.rs").read_bytes()))


def verify(write=False, rebuild=False, deps=None):
    image = d.read_target(d.NODE.read_bytes())
    relative = image.relative()
    dynamic = check_slots(image, relative)
    observations = handlers(image)
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or rebuild or deps:
        objects = compile_keys(deps)
    else:
        stored = json.loads(record_path.read_text())["records"]
        blob = bytes.fromhex(raw_path.read_text())
        objects = {}
        for r in stored:
            pos = r["source_offset"]
            objects[r["name"]] = (r["source_symbol"], blob[pos:pos+r["end"]-r["start"]],
                                  r["relocations"], r["extras"])
    raw, records = bytearray(), []
    bindings = {objects[n][0]: row[0] for n, row in FAMILIES.items()}
    for name, (start, dep, part, suffix) in FAMILIES.items():
        symbol, body, rel, extras = objects[name]
        require(part in symbol and suffix in symbol, "source symbol")
        _, end = image.exact_fde(start)
        off = image.offset(start)
        target = image.blob[off:off+end-start]
        metrics = check(name, body, target, rel, bindings)
        row = dict(name=name, start=start, end=end, dependency=dep, file_offset=off,
                   target_body_sha256=d.digest(target), source_symbol=symbol,
                   source_body_sha256=d.digest(body), source_offset=len(raw),
                   relocations=rel, linked_operands=[a for _, _, a in expected(name)],
                   extras=extras, comparison=metrics)
        if name in TABLES:
            va, count = TABLES[name]
            require(bindings.get(".rodata." + symbol) == va, "table binding")
            pos = image.offset(va)
            data = image.blob[pos:pos+20*count]
            row.update(table_va=va, table_offset=pos,
                       destinations=check_table(name, target, data, extras["table_addends"]))
        if name == "push":
            check_data(image, relative, extras["data"], bindings)
        records.append(row)
        raw.extend(body)
        print(f"{name:8} {start:#x} raw {metrics['raw_equal_bytes']}/{len(body)}, "
              f"non-relocation {metrics['equal_non_relocation_bytes']}/{len(body)-4*len(rel)}")
    totals = {k: sum(r["comparison"][k] for r in records) for k in
              ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes")}
    print(observations["site_count"], "instruction checks and", len(ROUTES), "paths")
    print(len(records), "qualified dependency bodies", totals)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, bin_flags=BIN, cargo=CARGO,
                  lock_sha256=d.digest((BASE / "Cargo.lock").read_bytes()),
                  source_sha256={p: d.digest(b) for p, b in inputs().items()},
                  capstone=d.capstone.__version__, dynamic=dynamic, observations=observations,
                  totals=totals, records=records)
    for path, text in [(record_path, json.dumps(packet, indent=2) + "\n"),
                       (raw_path, "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64)) + "\n")]:
        if write:
            path.write_text(text)
        else:
            require(path.read_text() == text, f"{path.name} differs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--deps", type=Path, help="reuse a locked release/deps build")
    args = parser.parse_args()
    verify(args.write, args.rebuild, args.deps)
