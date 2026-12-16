#!/usr/bin/env python3
"""RE-010. Trailing-stop order through the two exchange calls."""
import argparse
import csv
import importlib.util
import json
import os
import struct
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SWITCH = HERE.parent / "RE-010-node115-dispatch-switches"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_115", SWITCH / "verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require

ARMS = (89,)
ORACLE = importlib.util.spec_from_file_location("trailing_stop_115", HERE / "oracle.py")
oracle = importlib.util.module_from_spec(ORACLE)
ORACLE.loader.exec_module(oracle)


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 512) <= value <= (1 << 512):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_list(ARGS, "args")
    _exact_pinned(ARGS, "args")
    _exact_tuple(ARMS, "arms")
    _exact_pinned(ARMS, "arms")
    _exact_list(CARGO, "cargo")
    _exact_pinned(CARGO, "cargo")
    _exact_int(FMT, "fmt", 1 << 512, -(1 << 512))
    _exact_dict(IMPORTS, "imports")
    _exact_pinned(IMPORTS, "imports")

def operands(code, base):
    _exact_image_data(code, "code")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    fields = {}
    for ins in d.decode(code, base).values():
        if ins.bytes.startswith(b"\xff\x25"):
            require(ins.mnemonic == "jmp" and ins.size == 6, "tail jump")
            fields[ins.address + 2 - base] = (9, ins.address + 6 + struct.unpack_from("<i", ins.bytes, 2)[0])
        if ins.bytes.startswith((b"\xe8", b"\xff\x15")) or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            kind = 2 if ins.mnemonic == "lea" else 9 if ins.bytes[:2] == b"\xff\x15" else 4
            fields[ins.address + ins.size - 4 - base] = (kind, d.dest(ins))
    return fields


def function(image, start):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _, end = image.exact_fde(start)
    return image.blob[image.offset(start):image.offset(start)+end-start]


def paired(image, start, timed, changes, ranges=None):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(timed, "timed", 1 << 512, -(1 << 512))
    _exact_dict(changes, "changes")
    if ranges is not None:
        if type(ranges) not in (list, tuple):
            raise ValueError("ranges must be an exact list or tuple")
    # Compare two native bodies, including unchanged import and data destinations.
    a, b = function(image, start), function(image, timed)
    if ranges is None:
        ranges = [(start, start+len(a))]
    def spans(body, va):
        fields = {}
        for begin, end in ranges:
            require(start <= begin < end <= start + len(body), "range")
            i, j = begin-start, end-start
            for off, value in operands(body[i:j], va+i).items():
                fields[i+off] = value
        return fields
    left, right = spans(a, start), spans(b, timed)
    require(len(a) == len(b) and left.keys() == right.keys(), "paired extents")
    require(set(changes) <= {dst for _, dst in left.values()}, "unused binding")
    mask = set()
    for at, (kind, dst) in left.items():
        require(right[at] == (kind, changes.get(dst, dst)), "timed destination")
        mask.update(range(at, at+4))
    for begin, end in ranges:
        require(all(a[i] == b[i] or i in mask for i in range(begin-start, end-start)),
                "paired instructions")
    return dict(start=start, timed=timed, ranges=ranges, direct_operands=left, timed_operands=right)


def check_sites(image, entry):
    _exact_obj(image, "image")
    _exact_dict(entry, "entry")
    tables, wanted = {}, {}
    with (HERE / "sites.tsv").open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            start, at = int(row["fde"], 0), int(row["address"], 0)
            sites = wanted.setdefault(start, {})
            require(at not in sites, "duplicate site")
            sites[at] = row["instruction"]
    starts = {va for va, _, _ in entry.values()}
    for start in sorted(starts | wanted.keys()):
        body = function(image, start)
        ops = d.decode(body, start)
        sites = wanted.get(start, {})
        for at, text in sites.items():
            ins = ops[at]
            require(f"{ins.mnemonic} {ins.op_str}".strip() == text, f"site {at:#x}")
        tables[hex(start)] = dict(end=start+len(body), sha256=d.digest(body), site_count=len(sites))
    return tables


def entries(image):
    _exact_obj(image, "image")
    arms = (SWITCH / "arms.tsv").read_text().splitlines()
    rows = {}
    for row in csv.DictReader(arms, delimiter="\t"):
        kind, index = row["switch"], int(row["index"])
        if index not in ARMS:
            continue
        call, va = int(row["call_va"], 0), int(row["callee_va"], 0)
        off = image.offset(call)
        ins = d.decode(image.blob[off:off+5], call)[call]
        require(ins.mnemonic == "call" and d.dest(ins) == va, "switch handler")
        rows[kind, index] = va, call, row["variant"]
    return rows



BASE = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
SRC = ROOT / "src/action-dispatch/src/trailing_stop.rs"
PARSER = HERE.parent / "RE-002-node115-rust-decimal-parse-bindings/roots.tsv"
FMT = 0x1506710
ARGS = ["rustc", "+1.95.0", "--crate-type", "bin", "--crate-name", "amounts",
        "--edition", "2021", "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes",
        "-Ccodegen-units=16", "-Clto=thin"]
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "ad_val_ref"]
SLOTS = {
    0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
    0x64e5b38: 0x46aac00, 0x64e6a60: 0x3d19800, 0x64e50c8: 0x421e240,
    0x64e4d00: 0x3be4ba0, 0x64e4e60: 0x43099f0, 0x64e6468: 0x421e9d0,
    0x64e95c0: 0x5c44210, 0x64e0048: 0x16876b0, 0x64e0a70: FMT,
    0x64e95c8: 0x5c449c0, 0x64e0a78: 0x1688740, 0x64df6e8: 0x141e3a0,
}
IMPORTS = {0x64df508: b"memcpy", 0x64df9f8: b"bcmp"}


def links(image):
    _exact_obj(image, "image")
    relative = image.relative()
    require(all(relative.get(at) == dst for at, dst in SLOTS.items()), "relative slot")
    seen = set()
    for at, kind, ad, idx in image.relocations():
        if at not in IMPORTS:
            continue
        pos = image.named[".dynsym"]["offset"] + 24*idx
        name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, pos)[0]
        symbol = IMPORTS[at] + b"\0"
        require((kind, ad) == (6, 0) and image.blob[name:name+len(symbol)] == symbol, "import")
        seen.add(at)
    require(seen == IMPORTS.keys(), "missing import")
    with PARSER.open() as data:
        row, = [r for r in csv.DictReader(data, delimiter="\t") if r["start"] == "0x5c44210"]
        require("14from_str_exact" in row["reference_attribution"] and
                row["target_sha256"] == d.digest(function(image, 0x5c44210)), "exact parser")
    return {hex(k): hex(v) for k, v in SLOTS.items()} | {hex(k): v.decode() for k, v in IMPORTS.items()}


def sources():
    text = SRC.read_text()
    start = text.index("#[inline(never)]\nfn wire_size")
    end = text.index("\n}", start)+2
    code = text[start:end].replace("fn wire_size", "pub fn wire_size", 1)
    return {"amount.rs": (code + "\n").encode(), "main.rs": (HERE / "main.rs").read_bytes()}


def build(deps):
    if deps is not None:
        _exact_path(deps, "deps")
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    if deps is None:
        folder = work / HERE.name / "target"
        env = dict(os.environ, CARGO_TARGET_DIR=str(folder))
        env.setdefault("CARGO_BUILD_JOBS", "2")
        subprocess.run(CARGO, env=env, cwd=BASE, check=True)
        deps = folder / "release/deps"
    deps = deps.resolve()
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=work) as folder:
        out = Path(folder)
        for filename, text in sources().items():
            (out / filename).write_bytes(text)
        subprocess.run([*ARGS, "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={lib}",
                        "main.rs"], check=True, cwd=out)
        funcs = []
        for path in out.glob("amounts.amounts.*rcgu.o"):
            obj = d.Object(path.read_bytes())
            for name, idx, value, size in obj.functions:
                if not name.startswith("_ZN7amounts6amount9wire_size17h"):
                    continue
                section = ".text." + name
                body = obj.data[section]
                require(value == 0 and size == len(body) and obj.sections[idx]["name"] == section,
                        "source function extent")
                fields = []
                for off, info, ad in struct.iter_unpack("<QQq", obj.data[".rela" + section]):
                    symbol, sec, pos, length = obj.symbols[info >> 32]
                    item = dict(offset=off, width=4, kind=info & 0xffffffff, symbol=symbol, addend=ad)
                    if item["kind"] == 2:
                        raw = obj.data[obj.sections[sec]["name"]]
                        item["format_bytes"] = raw[pos:pos+length].hex()
                    else:
                        require(not pos, "unexpected symbol value")
                    fields.append(item)
                funcs.append((name, body, fields))
        only, = funcs
        return only


def formatter(image, source, target, fields):
    _exact_obj(image, "image")
    _exact_image_data(source, "source")
    _exact_image_data(target, "target")
    if type(fields) not in (list, tuple):
        raise ValueError("fields must be an exact list or tuple")
    expected = [
        (29, 9, "Display3fmt", 0x64e0a78), (57, 2, ".Lanon.", 0x458ca8),
        (73, 9, "format_inner", 0x64df6e8), (188, 9, "_rjem_malloc", 0x64df480),
        (236, 9, "_rjem_sdallocx", 0x64df4a0), (254, 9, "handle_error", 0x64df498),
        (280, 9, "_rjem_sdallocx", 0x64df4a0), (288, 4, "_Unwind_Resume", 0x63f0a50)]
    ops = [ins for ins in d.decode(target, FMT).values()
           if "rip" in ins.op_str or ins.mnemonic == "call"]
    require(len(ops) == len(fields) == len(expected), "formatter field count")
    for ins, item, (off, kind, label, va) in zip(ops, fields, expected, strict=True):
        require((item["offset"], item["kind"], item["width"], item["addend"]) == (off, kind, 4, -4)
                and source[off:off+4] == bytes(4) and label in item["symbol"], "formatter symbol")
        require(ins.address + ins.size == FMT + off + 4 and
                FMT + off + 4 + struct.unpack_from("<i", target, off)[0] == va, "formatter operand")
        if kind == 2:
            pos = image.offset(va)
            require(item["format_bytes"] == image.blob[pos:pos+8].hex(), "format data")
    result = d.compare(source, target, fields)
    require(result["relocation_qualified"], "formatter instructions")
    return result


def verify(write=False, rebuild=False, deps=None):
    _exact_bool(write, "write")
    _exact_bool(rebuild, "rebuild")
    if deps is not None:
        _exact_path(deps, "deps")
    _exact_tables()
    image = d.read_target(d.NODE.read_bytes())
    entries115 = entries(image)
    require(entries115 == {
        ("central", 89): (0x2c0bfa0, 0x2bdb162, "trailing_stop_order"),
        ("direct", 89): (oracle.DIRECT, 0x2bdcade, "trailing_stop_order"),
        ("timed", 89): (oracle.TIMED, 0x55fa9f2, "trailing_stop_order")}, "arm call")
    sites = check_sites(image, entries115)
    dynamic = links(image)
    pairs = [paired(image, a, b, {0x277e390: 0x57e1600})
             for a, b in [(0x28b5a70, 0x518e370), (0x274b760, 0x57c70c0)]]
    cases, events, coverage = oracle.compare(image.blob)
    for start, covered in coverage.items():
        code = d.decode(function(image, start), start)
        require(covered <= code.keys(), "instruction boundary")
        print(hex(start), len(covered), "of", len(code), "instructions reached")
        sites[hex(start)]["unreached"] = sorted(code.keys() - covered)
    forwarded = sum(bool(e["request"]) for e in events[:-2])
    require((len(events), forwarded) == (88, 40), "case totals")
    print(len(events), "paired probes,", forwarded, "of 86 public cases forwarded")
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or rebuild or deps is not None:
        symbol, raw, fields = build(deps)
    else:
        row, = json.loads(record_path.read_text())["records"]
        symbol, fields = row["source_symbol"], row["relocations"]
        raw = bytes.fromhex(raw_path.read_text())
    target = function(image, FMT)
    result = formatter(image, raw, target, fields)
    print(hex(FMT), "raw", result["raw_equal_bytes"], "/", len(raw),
          "non-relocation", result["equal_non_relocation_bytes"], "/", result["non_relocation_bytes"])
    record = dict(name="trailing_size_formatter", start=FMT, end=FMT+len(target),
                  file_offset=image.offset(FMT), source_symbol=symbol, source_offset=0,
                  source_bytes=len(raw), target_body_sha256=d.digest(target), source_body_sha256=d.digest(raw),
                  relocations=fields, comparison=result)
    packet = dict(target_sha256=d.SHA, capstone=d.capstone.__version__,
                  args=ARGS, cargo=CARGO, lock_sha256=d.digest((BASE / "Cargo.lock").read_bytes()),
                  source_sha256={k: d.digest(v) for k, v in sources().items()},
                  handler_sha256=d.digest(SRC.read_bytes()), sites_sha256=d.digest((HERE / "sites.tsv").read_bytes()),
                  anchors=sites, slots=dynamic, pairs=pairs, results=events, records=[record])
    for path, text in [(record_path, json.dumps(packet, indent=2)+"\n"),
                       (HERE / "vectors.tsv", cases.replace(" ", "\t")),
                       (raw_path, "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64))+"\n")]:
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
