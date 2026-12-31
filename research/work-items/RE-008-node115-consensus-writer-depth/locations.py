#!/usr/bin/env python3
"""Rebuild the final three caller Location records in the direct reference inventory."""
import argparse
import csv
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from replay import THIS, ROOT, HERE, MD, FLAGS, SHA, Target, Object, check, compare, sha, table

STAKES = THIS.parent / "RE-008-node115-consensus-staking-logic-byte-matches"
HEART = THIS.parent / "RE-008-node115-consensus-bincode-decode-and-staking-byte-matches"
PINS = {
    STAKES / "logic.rs": "d451d5903ef29ae913cdc08c6534cd860d530329e73f20ddcc260154b29708a0",
    HEART / "logic.rs": "b02dfe6528d841e8cc9798c96de9627d8accb8123bcd2d8f2ad32c8b2f3d9273",
    HEART / "logic_stubs.rs": "7612b7a73597c8feadea53e4a7096a9c922c8a8d5d2c5565cbff828256bb5138",
    HERE / "windows.tsv": "fc79e29f6ae328687ec0af8c884d22f55205e47f67f73dcbca3c3627fd621950",
}
SITES = {0x649cd58: (0x44ae86, 26, 15), 0x649cd70: (0x44ae86, 30, 15),
         0x64b8cf0: (0x430c77, 208, 39)}
CALLERS = {
    "validator_stakes": (0x4d3e1a0, "6quorum", ["Location", "3sum", "Location", "3sum"]),
    "heartbeat_tracker": (0x5a71e20, "consensus_hb_tracker_record_window",
                          ["Location", "record_loc", "get_now", "collect_hb"]),
}


def inputs(path):
    for file, digest in PINS.items():
        check(sha(file.read_bytes()) == digest, file.name)
    source = path / "node/src/consensus"
    source.mkdir(parents=True)
    old = (STAKES / "logic.rs").read_text()
    (source / "views.rs").write_text(old[old.index("pub enum L1Map"):old.index("/// Matches node")])
    shutil.copyfile(THIS / "validator_stakes.rs", source / "validator_stakes.rs")
    # Align the independently authored caller with the captured coordinates.
    # The filename, line and column are *inputs* to this data comparison.
    prior = (HEART / "logic.rs").read_text().splitlines(keepends=True)
    i, = [i for i, text in enumerate(prior) if "record_loc(&mut this.inner_b0" in text]
    prior[i] = " "*(38-prior[i].index("Location::caller()"))+prior[i]
    (source / "heartbeat_tracker.rs").write_text("\n"*(207-i)+"".join(prior))
    subprocess.run(FLAGS[:4]+["--crate-name=logic_stubs", "--crate-type=dylib", "-Copt-level=3",
                              str(HEART / "logic_stubs.rs"), "-o", "liblogic_stubs.so"],
                   cwd=path, check=True)
    subprocess.run(FLAGS[:4]+["--test", "-Copt-level=3", "-Coverflow-checks=yes",
                              "node/src/consensus/validator_stakes.rs", "-o", "check_stakes"],
                   cwd=path, check=True)
    subprocess.run(["./check_stakes"], cwd=path, check=True)


def metadata(target, path, obj, index, site):
    addr, line, col = SITES[site]
    (off, kind, add, _, body, value), = obj.relocs(index)
    check((off, kind) == (0, 1), "expected absolute path relocation")
    literal = path.encode()
    src = obj.body(body)[value+add:value+add+len(literal)]
    check(src == literal == target.read(".rodata", addr, len(literal)), "path")
    record = obj.body(index)
    check(record == struct.pack("<QQII", 0, len(src), line, col), "coordinates")
    check(target.relative[site] == addr, "path relocation")
    raw = target.read(".data.rel.ro", site, 24)
    check(raw == record, "full Location")
    return dict(site=site, path=path, line=line, column=col, source_hex=record.hex(),
                target_hex=raw.hex(), source_rela=[off, kind, add], target_rela=[site, 8, addr])


def collect(path, target):
    inputs(path)
    prior = {int(r["start"], 16): r for r in csv.DictReader(
        (HERE / "windows.tsv").read_text().splitlines(), delimiter="\t")}
    ops = table("operands.tsv")
    rows = []
    for unit, (start, token, roles) in CALLERS.items():
        name = f"node/src/consensus/{unit}.rs"
        args = FLAGS[:4]+["--crate-type=rlib", "-Copt-level=3", "-Coverflow-checks=yes",
                         "-Crelocation-model=pie", "-Clto=off", "--emit=obj"]
        if unit == "heartbeat_tracker":
            args.extend(["--extern", "logic_stubs=liblogic_stubs.so"])
        subprocess.run(args+["-o", unit+".o", name], cwd=path, check=True)
        obj = Object((path / (unit+".o")).read_bytes())
        dst = target.body(start)
        symbol, idx = obj.function(token, len(dst))
        src = obj.body(idx)
        check(sha(src) == prior[start]["source_sha256"] and sha(dst) == prior[start]["target_sha256"],
              "prior whole-function identity")
        fixed = bytearray(src)
        rel, sites = [], []
        refs = [r for r in ops if int(r["start"], 16) == start]
        for ref, link, role in zip(refs, obj.relocs(idx), roles, strict=True):
            off, typ, add, sym, section, value = link
            dest = int(ref["destination"], 16)
            pc = int(ref["pc"], 16)
            check((off, typ, add, value) == (int(ref["offset"]), int(ref["rela"]), -4, 0),
                  "caller operand")
            ins, = [i for i in MD.disasm(dst, start) if i.address == pc]
            check(ins.bytes.hex() == ref["target_instruction"] and src[off:off+4] == bytes(4),
                  "instruction")
            if role == "Location":
                check(typ == 2 and ins.mnemonic == "lea" and ins.address+ins.size+ins.disp == dest,
                      "Location LEA")
                record = metadata(target, name, obj, section, dest)
                target.relative[dest] ^= 1
                try:
                    metadata(target, name, obj, section, dest)
                except ValueError as error:
                    check(str(error) == "path relocation", "unexpected failure")
                else:
                    raise ValueError("accepted wrong filename")
                finally:
                    target.relative[dest] ^= 1
            else:
                check(role in sym and ins.mnemonic == "call", "call symbol")
                address = target.relative[dest] if typ == 9 else dest
                record = dict(destination=dest, callee=address, callee_sha256=sha(target.body(address)),
                              local_extent=obj.h[section][5] if section else None)
            sites.append(dict(pc=pc, symbol=sym, role=role, **record))
            rel.append(dict(offset=off, type=typ, width=4, addend=add))
            struct.pack_into("<i", fixed, off, dest+add-start-off)
        comparison = compare(src, dst, rel)
        check(comparison["relocation_qualified"] and fixed == dst, "whole caller")
        rows.append(dict(start=start, symbol=symbol, target_sha256=sha(dst), source_hex=src.hex(),
                         comparison=comparison, relocations=rel, sites=sites))
    check({s["site"] for row in rows for s in row["sites"] if s["role"] == "Location"}
          == set(SITES), "location coverage")
    return dict(target_sha256=SHA, callers=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
        doc = collect(Path(temp), Target())
    path = THIS / "locations.json"
    data = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    if args.write and not path.exists():
        path.write_bytes(data)
    check(path.read_bytes() == data, "Location replay")
    for caller in doc["callers"]:
        print(hex(caller["start"]), caller["comparison"]["bytes"], "caller bytes at fixed layout")
        for item in caller["sites"]:
            if item["role"] == "Location":
                print(hex(item["pc"]), hex(item["site"]), item["path"], item["line"], item["column"])
    print("3 source records and pointers equal, 3 changed path pointers rejected")
