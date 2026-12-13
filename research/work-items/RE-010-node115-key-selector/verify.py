#!/usr/bin/env python3
"""Verify the #115 key selector, all 92 table entries and each call site."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "src/action-dispatch/src"
SWITCH = HERE.parent / "RE-010-node115-dispatch-switches"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_115", SWITCH / "verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require
BASE, TABLE, SIZE = 0x2bdb5b0, 0x60a080, 865
FLAGS = ["--edition", "2021", "-Copt-level=3", "-Coverflow-checks=yes", "--emit=obj"]
DEST = {"vec": (0x27848b0, "orders"), "scalar": (0x2785b80, "asset"),
        "special": (0x451e890, "from_iter")}


def inputs():
    # Isolate the crate types without linking any captured object or callee.
    checks = (SRC / "checks.rs").read_text()
    begin = checks.index("#[derive(", checks.index("pub const MISSING_USER"))
    end = checks.index(";", checks.index("pub type Selection =")) + 1
    vote = (SWITCH / "roots.rs").read_text()
    return {"checks.rs": "use std::collections::BTreeSet;\n" + checks[begin:end] + "\n",
            "vote.rs": vote[vote.index("#[repr(u64)]"):vote.index("type Act =")],
            "dispatch.rs": (SRC / "dispatch.rs").read_text(),
            "key_selector.rs": (SRC / "key_selector.rs").read_text(),
            "kroot.rs": (HERE / "kroot.rs").read_text()}


def compile_object(files):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        path = Path(temp)
        for name, code in files.items():
            (path / name).write_text(code)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "kroot.rs"], cwd=temp, check=True)
        return d.Object((path / "kroot.o").read_bytes())


def extract(obj):
    (symbol, sec, value, size), = [s for s in obj.functions if "11select_keys17h" in s[0]]
    text = obj.sections[sec]["name"]
    body, table = obj.data[text], ".rodata." + symbol
    require(text == ".text." + symbol and value == 0 and size == len(body) == SIZE, "Rust extent")
    require(obj.data[table] == bytes(92*4), "table data")
    jumps = []
    for off, kind, label, addend in obj.relocations(table):
        require((off, kind, label) == (4*len(jumps), 2, text), "table relocation")
        jumps.append(addend - off)
    rel = []
    for off, kind, label, addend in obj.relocations(text):
        method = "table"
        if label != table:
            if "BTreeSet" in label and "9from_iter17h" in label:
                method = "from_iter"
            else:
                marker = re.search(r"KeySelectors\$GT\$\d+([a-z0-9_]+)17h", label)
                require(marker, "unknown selector symbol")
                method = marker[1]
        rel.append(dict(offset=off, width=4, kind=kind, symbol=label, addend=addend, method=method))
    return symbol, body, jumps, rel


def prior():
    src = HERE.parent / "action-dispatch-tag-tables-115/arms.tsv"
    with src.open() as f:
        rows = [r for r in csv.DictReader(f, delimiter="\t") if r["function"] == "selector"]
    require([int(r["index"]) for r in rows] == list(range(92)), "prior order")
    return rows


def walk(decoded, address):
    path = []
    while True:
        require(address in decoded and len(path) < 40, "invalid arm edge")
        ins = decoded[address]
        path.append(ins)
        if ins.mnemonic in ("ret", "call") or (ins.mnemonic == "jmp" and ins.op_str == "r8"):
            return path
        address = int(ins.op_str, 0) if ins.mnemonic == "jmp" else address + ins.size


def analyze(body, jumps, rel, target, offsets):
    require(len(body) == len(target) == SIZE, "extent")
    require(len(jumps) == len(offsets) == 92, "table count")
    rows, variants = prior(), d.variants()
    source, native = d.decode(body, 0), d.decode(target, BASE)
    refs = {r["offset"]: r for r in rel}
    linked = {}
    for ins in native.values():
        if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            linked[ins.address + ins.size - 4 - BASE] = d.dest(ins)
    require(len(rel) == len(linked) == 30 and linked.keys() == refs.keys(), "operand census")
    require(refs[0x1b]["method"] == "table" and linked[0x1b] == TABLE, "table reference")
    for pos, item in refs.items():
        require(item["addend"] == -4 and item["kind"] == (2 if pos == 0x1b else 4)
                and item["width"] == 4 and body[pos:pos+4] == bytes(4), "relocation")
    seen = set()
    routes = []
    for i, row in enumerate(rows):
        arm = TABLE + offsets[i]
        require(arm == int(row["table_target"], 0) == BASE + jumps[i], "table destination")
        path = walk(native, arm)
        rebuilt = walk(source, jumps[i])
        kind = row["kind"]
        call, dest, method = None, None, None
        if kind == "empty":
            require(path[-1].mnemonic == "ret" and
                    [ins.op_str for ins in path[:3]] == ["qword ptr [rdi + 8], 0",
                                                         "qword ptr [rdi + 0x18], 0",
                                                         "word ptr [rdi], 0x1a2"], "empty set")
        elif kind == "nest":
            require(i == 52 and path[0].op_str == "rsi, qword ptr [rsi + 0x20]"
                    and path[-1].op_str == "r8", "nested dispatch")
        else:
            call = path[-1].address
            require(path[-1].mnemonic == rebuilt[-1].mnemonic == "call" and
                    call == BASE + rebuilt[-1].address, "call site")
            if kind == "fwd8":
                dest, method = int(row["parameter"], 0), variants[i]
                require(path[0].op_str == "rsi, 8" and path[0].mnemonic == "add", "payload")
            else:
                dest, method = DEST[kind]
                if kind == "scalar":
                    field = int(row["parameter"], 0)
                    require(path[0].op_str == f"eax, dword ptr [rsi + {field:#x}]", "asset field")
                if kind == "vec":
                    require(path[1].op_str == "rcx, qword ptr [rsi + 0x18], 0x38", "order stride")
            slot = call + 1 - BASE
            require(refs[slot]["method"] == method and linked[slot] == dest, "call binding")
            seen.add(slot)
        routes.append(dict(index=i, variant=variants[i], kind=kind, target=arm,
                           source_offset=jumps[i], call=call, destination=dest, method=method))
    require(seen == linked.keys() - {0x1b}, "unreached call")
    comparison = d.compare(body, target, rel)
    # A separate instruction-order check. It never changes the raw inputs or masks.
    usd = routes[40]
    start = usd["target"]
    before, after = walk(native, start), walk(source, start-BASE)
    for group, pos in ((before, 0), (after, 6)):
        calc = group[pos]
        require(calc.mnemonic == "lea" and calc.op_str == "rax, [rdi + 8]", "set destination")
        stores = [ins for j, ins in enumerate(group[:7]) if j != pos]
        require(all(ins.mnemonic == "mov" for ins in stores) and [ins.op_str for ins in stores] == [
            "qword ptr [rsp + 0x20], 4", "qword ptr [rsp + 0x28], 0", "qword ptr [rsp], 1",
            "qword ptr [rsp + 8], 0", "qword ptr [rsp + 0x10], 1", "qword ptr [rsp + 0x18], 0"],
            "transfer iterator")
        require(calc.size == 4 and group[7].address - group[0].address == 57, "schedule length")
    # The only variable instructions are the seven above and actual ELF operands.
    changed = comparison["non_relocation_difference_offsets"]
    require(len(changed) == 56 and all(start-BASE <= x < start-BASE+57 for x in changed),
            "unexpected instruction differences")
    return routes, linked, comparison


def verify(write=False):
    image = d.read_target(d.NODE.read_bytes())
    _, end = image.exact_fde(BASE)
    require(end == BASE+SIZE, "native FDE")
    offset = image.offset(BASE)
    target = image.blob[offset:offset+SIZE]
    offsets = struct.unpack_from("<92i", image.blob, image.offset(TABLE))
    source = inputs()
    symbol, body, jumps, rel = extract(compile_object(source))
    routes, linked, comparison = analyze(body, jumps, rel, target, offsets)
    destinations = sorted(set(r["destination"] for r in routes if r["destination"]))
    for addr in destinations:
        image.exact_fde(addr)
    packet = dict(target_sha256=d.SHA, start=BASE, end=end, file_offset=offset, table=TABLE,
                  target_table_offsets=offsets, source_table_offsets=jumps,
                  target_body_sha256=d.digest(target), source_body_sha256=d.digest(body),
                  flags=FLAGS, capstone=d.capstone.__version__, symbol=symbol,
                  inputs={k: d.digest(v.encode()) for k, v in source.items()},
                  relocations=rel, linked=linked, routes=routes, comparison=comparison)
    print(f"{BASE:#x}..{end:#x}  {len(routes)} offsets agree, {len(linked)-1} calls, "
          f"{len(destinations)} distinct destinations")
    print(f"{comparison['raw_equal_bytes']}/{SIZE} raw, "
          f"{comparison['equal_non_relocation_bytes']}/{comparison['non_relocation_bytes']} "
          "non-relocation bytes, unmatched")
    for name, value in [("records.json", json.dumps(packet, indent=2) + "\n"),
                        ("rebuilt.hex", "\n".join(body[i:i+64].hex() for i in range(0,SIZE,64))+"\n")]:
        path = HERE / name
        if write:
            path.write_text(value)
        else:
            require(path.read_text() == value, f"{name} differs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    verify(parser.parse_args().write)
