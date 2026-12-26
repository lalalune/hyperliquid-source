"""Validate the two hourly switch builds and the recorded #115 evidence."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from byte_progress import compare, digest, require
import unlink_check
from trace_switch import START, END, REMOVE, exercise
from x86_115 import SHA256, load_image

op = runpy.run_path(str(HERE.parent / "open/verify.py"))
Build, read, destination = op["Build"], op["read"], op["destination"]

# Displacement offset, relocation kind, destination and expected compiler role.
FIELDS = [
    (35, 9, 0x64E0990, "3Utc3now"), (57, 9, 0x64E0F58, "13calendar_hour"),
    (116, 2, 0x15EBBA0, "fmt..Display"), (147, 9, 0x64E0B68, "liner_date..Day"),
    (162, 2, 0x43AA84, ".Lanon."), (181, 9, 0x64DF6E8, "format_inner"),
    (260, 9, 0x64E0B70, "liner_date..Hour"), (275, 2, 0x43AB07, ".Lanon."),
    (294, 9, 0x64DF6E8, "format_inner"), (318, 9, 0x64E0020, "RecordWriter4open"),
    (411, 4, 0x154F2A0, "record_writer..RecordWriter"),
    (485, 9, 0x64E0950, "daily_liner7is_file"), (509, 9, 0x64E0930, "fs8metadata"),
    (548, 4, 0x150C590, "io..error..Error"),
    (581, 9, 0x64E0A28, "21remove_file_if_exists"), (608, 9, 0x64DF508, "memcpy"),
    (629, 9, 0x64DF4A0, "_rjem_sdallocx"), (670, 2, 0x467008, ".rodata."),
    (677, 2, 0x63FDDD8, ".data.rel.ro."), (684, 2, 0x63FDBF0, ".data.rel.ro."),
    (700, 9, 0x64DF6A0, "unwrap_failed"), (802, 9, 0x64DF4A0, "_rjem_sdallocx"),
    (827, 4, 0x154F2A0, "record_writer..RecordWriter"),
    (847, 9, 0x64DF4A0, "_rjem_sdallocx"), (859, 4, 0x154F5B0, "backend..Registration"),
    (867, 4, 0x63F0A50, "_Unwind_Resume"),
    (873, 9, 0x64DF4C0, "panic_in_cleanup"), (879, 9, 0x64DF4C0, "panic_in_cleanup"),
]
SLOTS = {
    0x64E0990: 0x1629690, 0x64E0F58: 0x1567AD0, 0x64E0B68: 0x150CE90,
    0x64E0B70: 0x150CF50, 0x64DF6E8: 0x141E3A0, 0x64E0020: 0x14C3B30,
    0x64E0950: 0x1500D20, 0x64E0930: 0x5C9C810, 0x64E0A28: REMOVE,
    0x64DF4A0: 0x635DE30, 0x64DF6A0: 0x1680C30, 0x64DF4C0: 0x1680CAB,
    0x64E0FA0: START, 0x63FDDD8: 0x154F290, 0x63FDDF0: 0x1457040,
    0x64E0A30: 0x167E030, 0x64DF4B0: 0x5CA84B0, 0x64DF9F0: 0x5C87D50,
}
IMPORTS = {0x64DF508: "memcpy", 0x64E0A38: "unlink", 0x64DFFC8: "__errno_location"}
TEXT = {162: b"\xc0\x01/\xc0\0", 275: b"\xc0\x08/hourly/\xc0\x01/\xc0\0",
        670: b"called `Result::unwrap()` on an `Err` value"}
REGIONS = [[25,185,760,0], [272,322,765,0], [407,415,706,0], [477,585,765,0],
           [585,667,None,0], [667,704,770,0], [781,783,877,1], [822,863,871,1],
           [863,883,None,0]]
VTABLE = [(0, 0x154F290, "drop_in_place$LT$anyhow..Error"),
          (24, 0x1457040, "Debug$u20$for$u20$anyhow..Error")]


def context(im):
    require(im.exact_fde(START) == (START, END) and
            im.exact_fde(REMOVE) == (REMOVE, 0x1502D92), "switch and removal FDEs")
    caller = 0x1545DDE
    call = read(im, caller, 6)
    require(im.fde(caller)[0] == 0x1545D20 and call[:2] == b"\xff\x15" and
            caller+6+struct.unpack_from("<i", call, 2)[0] == 0x64E0FA0, "incoming call")
    relative = []
    for slot, target in SLOTS.items():
        require(im.relative()[slot] == target, f"RELATIVE at {slot:#x}")
        relative.append([slot, target, im.exact_fde(target)[1]])
    imports = []
    for slot, name in IMPORTS.items():
        (k, a, i), = [(k, a, i) for s, k, a, i in im.relocations() if s == slot]
        sym = im.named[".dynsym"]["address"] + i*24
        offset, = struct.unpack("<I", read(im, sym, 4))
        require((k, a) == (6, 0) and read(im, im.named[".dynstr"]["address"]+offset,
                len(name)+1) == name.encode()+b"\0", f"import {name}")
        imports.append([slot, name, i])
    return dict(caller=caller, instruction=call.hex(), relative=relative, imports=imports,
                resume=op["prior"]["unwind_resume"](im, 0x63F0A50))


def compare_body(source, target, masks):
    require(len(source) == len(target) == END-START, "extent")
    for field, (p, kind, addr, _) in zip(masks, FIELDS, strict=True):
        require(field == dict(offset=p, kind=kind, addend=-4), f"field {p}")
        require(source[p:p+4] == bytes(4), f"unplaced addend {p}")
        require(destination(START, target, field) == addr, f"redirect {p}")
    score = compare(source, target, masks)
    require(score["relocation_qualified"] and score["raw_equal_bytes"] == 778, "fixed bytes")
    return score


def check_material(im, fields):
    for entry, (p, k, va, role) in zip(fields, FIELDS, strict=True):
        require((entry["offset"], entry["destination"]) == (p, va) and
                role in entry["symbol"], f"binding {p}")
        if k == 9:
            require(entry["resolved"] == SLOTS.get(va, IMPORTS.get(va)), f"slot {p}")
        if p in TEXT:
            require(bytes.fromhex(entry["bytes"]) == TEXT[p] == read(im, va, len(TEXT[p])),
                    f"format data {p}")
        if p == 677:
            require(bytes.fromhex(entry["bytes"]) == read(im, va, 32) ==
                    struct.pack("<4Q", 0, 8, 8, 0), "error vtable")
            for (off, addr, sym), (i, fn, hint) in zip(entry["methods"], VTABLE, strict=True):
                require((off, addr) == (i, fn) and hint in sym and im.relative()[va+i] == fn,
                        "vtable method")
        if p == 684:
            loc = entry["location"]
            path = b"base/src/daily_liner.rs"
            require(loc["address"] == va and bytes.fromhex(loc["descriptor"]) ==
                    read(im, va, 24) == struct.pack("<QQII", 0, len(path), 58, 51) and
                    read(im, im.relative()[va], len(path)) == path == loc["path"].encode() and
                    (loc["line"], loc["column"]) == (58, 51) and
                    (HERE/"driver.rs").read_text().splitlines()[57][50:] == "unwrap();",
                    "removal unwrap location")


def extract(folder):
    objs = [Build(p.read_bytes()) for p in sorted(folder.glob("daily.daily.*.rcgu.o"))]
    (obj, name), = [(o, n) for o in objs for n in o.functions if "11into_hourly" in n]
    raw, masks = obj.functions[name]
    require(raw == obj.data[".text."+name], "whole section")
    return obj, name, raw, masks


def from_build(im, folder, fde):
    obj, name, raw, masks = extract(folder)
    target = read(im, START, END-START)
    bindings = []
    ops = obj.operands(".text."+name)
    for (p, k, add, (sym, sec, at)), (i, kind, addr, role) in zip(ops, FIELDS, strict=True):
        require((p, k, add) == (i, kind, -4) and role in sym, f"object field {p}")
        row = dict(offset=p, destination=addr, symbol=sym)
        if k == 9:
            row["resolved"] = SLOTS.get(addr, IMPORTS.get(addr))
        elif p in TEXT:
            row["bytes"] = obj.data[sec][at:at+len(TEXT[p])].hex()
        elif p == 677:
            require(at == 0, "table offset")
            row.update(bytes=obj.data[sec].hex(), methods=[])
            for (off, typ, a, (s, _, v)), (o, va, _) in zip(obj.operands(sec), VTABLE, strict=True):
                require((off, typ, a, v) == (o, 1, 0, 0), "table relocation")
                row["methods"].append([off, va, s])
        elif p == 684:
            require(at == 0, "location offset")
            row["location"] = op["location"](im, obj, sec, addr)
        bindings.append(row)
    check_material(im, bindings)
    key = ".gcc_except_table."+name
    lsda = obj.data[key]
    require(not list(obj.operands(key)) and lsda == read(im, fde["lsda"], 64), "object LSDA")
    doc = dict(target_sha256=SHA256, start=START, end=END, symbol=name, relocations=masks,
               comparison=compare_body(raw, target, masks), bindings=bindings,
               source_body_sha256=digest(raw), target_body_sha256=digest(target),
               lsda=dict(address=fde["lsda"], bytes=lsda.hex(), regions=REGIONS),
               removal=unlink_check.read_build(folder, Build))
    return doc, raw


def controls(raw, target, masks):
    masked = {i for r in masks for i in range(r["offset"], r["offset"]+4)}
    bad = bytearray(target)
    for i in range(len(target)):
        bad[i] ^= 1
        valid = compare(raw, bad, masks)["relocation_qualified"]
        require(valid == (i in masked), f"mask at {i}")
        if valid:
            try:
                compare_body(raw, bad, masks)
            except ValueError as exc:
                require(str(exc).startswith("redirect "), "unexpected rejection")
            else:
                raise AssertionError(f"accepted redirected operand {i}")
        bad[i] ^= 1
    return dict(fixed=len(raw)-len(masked), redirected=len(masked))


def verify(im, doc, raw, fde, sites, removal_fde, removal_sites):
    require(doc["target_sha256"] == SHA256 and (doc["start"], doc["end"]) ==
            (START, END), "artifact and extent")
    target = read(im, START, END-START)
    require((digest(raw), digest(target)) ==
            (doc["source_body_sha256"], doc["target_body_sha256"]), "body digests")
    masks = doc["relocations"]
    require(compare_body(raw, target, masks) == doc["comparison"], "score")
    check_material(im, doc["bindings"])
    require(fde["end"] == END and fde["lsda"] == 0x1795A0 and
            op["regions"](START, sites) == REGIONS and doc["lsda"] ==
            dict(address=0x1795A0, bytes=read(im, 0x1795A0, 64).hex(), regions=REGIONS),
            "exception table")
    doc["removal_score"] = unlink_check.verify(im, doc["removal"], op, removal_fde, removal_sites)
    previous = read(im, REMOVE, 530)
    for kind, n, count in (("direct", 446, 23), ("unaddressed", 533, 27), ("local", 530, 27)):
        attempt = doc[kind]
        source = bytes.fromhex(attempt["source"])
        require(len(source) == n and len(attempt["relocations"]) == count, kind)
        if kind == "local":
            rejected = compare(source, previous, attempt["relocations"])
            require(not rejected["relocation_qualified"] and
                    rejected["non_relocation_difference_offsets"] == [358,370,507],
                    "same-length control")
            doc["local_score"] = rejected
    for label, size, count in [("unit", 868, 28), ("predicate", 915, 29)]:
        ctrl = doc[label]
        require(len(bytes.fromhex(ctrl["source"])) == size and
                len(ctrl["relocations"]) == count and size != len(raw), label)
    return controls(raw, target, masks)


EXPECTED_OFFLINE_EXACT = ['RE-001 #3906 node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', "0x1546000..0x1546373 {'bytes': 883, 'raw_equal_bytes': 778, 'relocation_bytes': 112, 'non_relocation_bytes': 771, 'equal_non_relocation_bytes': 771, 'raw_equal': False, 'relocation_qualified': True}", '28 bindings, 64 LSDA bytes, nine regions, two error methods, three imports', "rejected mutations {'fixed': 771, 'redirected': 112}", 'unit return 868 vs 883, is_ok_and 915 vs 883', "0x1502b80..0x1502d92 {'bytes': 530, 'raw_equal_bytes': 429, 'relocation_bytes': 108, 'non_relocation_bytes': 422, 'equal_non_relocation_bytes': 422, 'raw_equal': False, 'relocation_qualified': True}", '27 references, seven additional bindings, 48 LSDA bytes, six regions, existing window', 'removal controls 446 and 533 vs 530, 530 with mismatches at 358, 370, 507', 'argument initializer 2448 vs 2364', 'cases 35 instructions 4958 distinct 288']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

EXPECTED_CALENDAR_EXACT = ['#![forbid(unsafe_code)]', '//! UTC adapter and imports for the private unlink helper in daily_liner.rs.', 'use chrono::{DateTime, Utc};', 'use node115_base::{build_mode, daily_liner::is_file, limited_display};', 'use std::fs;', '', '#[inline(never)]', 'pub fn calendar_hour(now: &DateTime<Utc>) -> u8 {', '    node115_base::time::calendar_hour(&now.naive_utc())', '}']

def calendar_exact_mismatch(value):
    return None if list(value) == EXPECTED_CALENDAR_EXACT else 'calendar.rs'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')
    if calendar_exact_mismatch((_packet / 'calendar.rs').read_text().splitlines()):
        raise SystemExit('calendar.rs exact mismatch')

def main():
    _exact_packet_check()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--builds", type=Path, nargs=7,
                        metavar=("A", "B", "UNIT", "PREDICATE", "DIRECT", "UNADDRESSED", "LOCAL"))
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.builds is not None, "rebuild to write")
    im = load_image()
    secs = sections(im.blob)
    fdes = {f["start"]: f for f in eh_frame_records(im.blob, secs)[1]
            if f["start"] in (START, REMOVE)}
    fde, removal = fdes[START], fdes[REMOVE]
    removal_sites = parse_lsda(im.blob, secs, removal)
    sites = parse_lsda(im.blob, secs, fde)
    records, archive = HERE/"records.json", HERE/"body.bin"
    if args.builds:
        a, b, unit, predicate, direct, unaddressed, local = args.builds
        doc, raw = from_build(im, a, fde)
        require((doc, raw) == from_build(im, b, fde), "two builds")
        for label, path in (("unit", unit), ("predicate", predicate)):
            _, _, code, fields = extract(path)
            doc[label] = dict(source=code.hex(), relocations=fields)
        for label, path in (("direct", direct), ("unaddressed", unaddressed), ("local", local)):
            obj, name = unlink_check.function(unlink_check.units(path, Build))
            code, fields = obj.functions[name]
            doc[label] = dict(source=code.hex(), relocations=fields)
    else:
        doc, raw = json.loads(records.read_bytes()), archive.read_bytes()
    doc["controls"] = verify(im, doc, raw, fde, sites, removal, removal_sites)
    doc["context"] = context(im)
    doc["behavior"] = exercise(im, sites)
    encoded = (json.dumps(doc, indent=2)+"\n").encode()
    if args.write:
        records.write_bytes(encoded)
        archive.write_bytes(raw)
    require(encoded == records.read_bytes() and raw == archive.read_bytes(), "exports")
    print("RE-001 #3906 node115", SHA256)
    print("0x1546000..0x1546373", {k: v for k, v in doc["comparison"].items() if not isinstance(v, list)})
    print("28 bindings, 64 LSDA bytes, nine regions, two error methods, three imports")
    print("rejected mutations", doc["controls"])
    print("unit return 868 vs 883, is_ok_and 915 vs 883")
    print("0x1502b80..0x1502d92", {k: v for k, v in doc["removal_score"].items() if not isinstance(v, list)})
    print("27 references, seven additional bindings, 48 LSDA bytes, six regions, existing window")
    print("removal controls 446 and 533 vs 530, 530 with mismatches at 358, 370, 507")
    print("argument initializer", len(bytes.fromhex(doc["removal"]["material"][1]["initializer"])),
          "vs 2364")
    vm = doc["behavior"]
    print("cases", len(vm["cases"]), "instructions", vm["instructions"], "distinct", vm["distinct"])


if __name__ == "__main__":
    main()
