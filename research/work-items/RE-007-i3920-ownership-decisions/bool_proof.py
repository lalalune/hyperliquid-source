#!/usr/bin/env python3
"""Rebuild or replay a Rust core formatter against #115. Only compiler code is built."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from verify import ELF, HERE, SHA, Witness, bool_consumer, incoming, need, sha
from byte_progress import compare
from elf_index import sections


START, END = 0x543c4f0, 0x543c509
DIR = "research/work-items/RE-007-i3920-ownership-decisions/"
COMMAND = ["rustc", "+1.95.0", "--crate-type", "staticlib", "-C", "opt-level=3", "-C",
           "overflow-checks=yes", "--edition=2021", "--target", "x86_64-unknown-linux-gnu",
           "-C", "lto=thin", "-C", "codegen-units=1", "boolean.rs"]


def rebuild():
    archiver = shutil.which("gar") or shutil.which("ar")
    need(archiver, "GNU ar is required to extract the static archive")
    print(subprocess.check_output(COMMAND[:2]+["-Vv"], text=True).rstrip())
    print(" ".join(COMMAND))
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copy(HERE/"boolean.rs", tmp)
        subprocess.run(COMMAND, cwd=tmp, check=True)
        names = subprocess.check_output([archiver, "t", "libboolean.a"], cwd=tmp, text=True)
        member, = (x for x in names.splitlines() if x.startswith("boolean.boolean.") and x.endswith(".rcgu.o"))
        print("archive member", member)
        return subprocess.check_output([archiver, "p", "libboolean.a", member], cwd=tmp)


def object_data(blob):
    need(struct.unpack_from("<HH", blob, 16) == (1, 62), "expected x86-64 compiler object")
    parts = sections(blob)
    named = {x["name"]: i for i, x in enumerate(parts)}
    def data(i):
        row = parts[i]
        return blob[row["offset"]:row["offset"]+row["size"]]
    strings = data(named[".strtab"])
    syms = []
    for off, info, _, section, value, n in struct.iter_unpack("<IBBHQQ", data(named[".symtab"])):
        name = strings[off:strings.index(0, off)].decode()
        syms.append((name, info & 15, section, value, n))
    name, _, idx, offset, n = next(x for x in syms if x[1] == 2 and "14ParseBoolError" in x[0])
    need("4core3str5error" in name and "3fmt5Debug3fmt" in name, "not core Debug")
    need(offset == 0 and n == len(data(idx)) == END-START, "compiler extent")
    field, info, addend = struct.unpack("<QQq", data(named[".rela"+parts[idx]["name"]]))
    kind = info & 0xffffffff
    _, _, lit, loc, _ = syms[info >> 32]
    need((field, kind, addend, loc) == (14, 2, -4, 0), "PC32 relocation")
    need(data(lit) == b"ParseBoolError", "wrong compiler literal")
    rel = {"kind": kind, "offset": field, "width": 4, "addend": addend, "literal": data(lit).decode()}
    tables = []
    for section, i in named.items():
        if section.startswith(".rela.data.rel.ro."):
            for at, tag, bias in struct.iter_unpack("<QQq", data(i)):
                if syms[tag >> 32][2] == idx:
                    need((at, tag & 0xffffffff, bias) == (24, 1, 0), "debug relocation")
                    tables.append(data(named[section[5:]]))
    need(tables == [struct.pack("<QQQQ", 0, 0, 1, 0)], "debug table shape")
    print("object", sha(blob), "function", name, "bytes", n, "relocation", rel)
    return data(idx), rel, name


def validate(elf, body, rel, addr):
    raw = elf.body(START)
    need(elf.end[START] == END and len(body) == len(raw), "target extent")
    need((rel["offset"], rel["kind"], rel["width"], rel["addend"]) == (14, 2, 4, -4), "wrong field")
    need(body[14:18] == bytes(4), "nonzero compiler field")
    literal = rel["literal"].encode()
    need(len(literal) == 14 and elf.bytes(addr, 14) == literal, "wrong data binding")
    result = compare(body, raw, [rel])
    need(result["relocation_qualified"] and not result["raw_equal"], "unplaced comparison")
    placed = bytearray(body)
    struct.pack_into("<i", placed, rel["offset"], addr+rel["addend"]-(START+rel["offset"]))
    need(bytes(placed) == raw, "placed comparison")
    return result


def controls(elf, body, rel, ptr):
    rejected = 0
    for i in range(len(body)):
        data = bytearray(body)
        data[i] ^= 1
        try:
            validate(elf, bytes(data), rel, ptr)
        except ValueError:
            rejected += 1
    need(rejected == 25, "accepted body mutation")
    for bad, addr in [(dict(rel, kind=4), ptr), (dict(rel, offset=15), ptr), (dict(rel, addend=0), ptr),
                      (dict(rel, width=8), ptr), (dict(rel, literal="struct PerpDex"), ptr),
                      (rel, 0x7c83b1), (dict(rel, literal="struct PerpDex"), 0x7c83b1)]:
        try:
            validate(elf, body, bad, addr)
        except ValueError:
            rejected += 1
    need(rejected == 32 and not compare(body, elf.body(START), [])["relocation_qualified"], "wrong control")
    print("rejected 25 single-byte flips, 7 relocation/literal changes and missing field")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true", help="compile Rust and compare to archived compiler object")
    ap.add_argument("--emit", type=Path, help="write fresh proof outside this packet")
    args = ap.parse_args()
    if args.emit:
        need(args.rebuild and args.emit.resolve() != HERE, "--emit needs a new path and --rebuild")
    print("Linux x86-64 node #115", SHA)
    elf = ELF()
    witness = Witness(elf, incoming(elf, {START}))
    bool_consumer(witness)
    raw = rebuild() if args.rebuild else bytes.fromhex((HERE/"formatter-object.hex").read_text())
    body, rel, symbol = object_data(raw)
    if args.rebuild and not args.emit:
        # Host metadata need not agree. The ELF code, method, vtable and literal must agree.
        archived = bytes.fromhex((HERE/"formatter-object.hex").read_text())
        need((body, rel, symbol) == object_data(archived), "compiler drift")
        raw = archived
    ptr = elf.rel(START+18)
    result = validate(elf, body, rel, ptr)
    print("source", body.hex(), "target", elf.body(START).hex())
    print("literal", hex(ptr), "counts", result, "placed 25/25")
    controls(elf, body, rel, ptr)
    rec = {"start": START, "end": END, "source_offset": 0, "source_body_sha256": sha(body),
           "symbol": symbol, "relocations": [rel], "literal_va": ptr, "target_body_sha256": sha(elf.body(START)),
           "comparison": result, "placed_equal_bytes": 25, "vtable": 0x64aae20, "caller": 0x5654bf0}
    report = {"node115_sha256": SHA, "compiler": COMMAND, "compiler_object_sha256": sha(raw),
              "input_sha256": sha((HERE/"boolean.rs").read_bytes()), "records": [rec],
              "bindings": witness.rows}
    files = {"formatter-object.hex": raw.hex()+"\n", "formatter.hex": body.hex()+"\n",
             "bool-proof.json": json.dumps(report, sort_keys=True, indent=2)+"\n"}
    for name, value in files.items():
        if args.emit:
            args.emit.mkdir(parents=True, exist_ok=True)
            (args.emit/name).write_text(value)
        else:
            need((HERE/name).read_text() == value, "archived "+name)
    print("ParseBoolError::Debug::fmt 0x543c4f0..0x543c509 verified")


if __name__ == "__main__":
    main()
