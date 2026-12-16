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
    _exact_int(BASE, "base", 1 << 512, -(1 << 512))
    _exact_dict(DEST, "dest")
    _exact_pinned(DEST, "dest")
    _exact_list(FLAGS, "flags")
    _exact_pinned(FLAGS, "flags")
    _exact_path(HERE, "here")
    _exact_path(ROOT, "root")
    _exact_int(SIZE, "size", 1 << 512, -(1 << 512))
    _exact_path(SRC, "src")
    _exact_path(SWITCH, "switch")
    _exact_int(TABLE, "table", 1 << 512, -(1 << 512))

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
    _exact_dict(files, "files")
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        path = Path(temp)
        for name, code in files.items():
            (path / name).write_text(code)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "kroot.rs"], cwd=temp, check=True)
        return d.Object((path / "kroot.o").read_bytes())


def extract(obj):
    _exact_obj(obj, "obj")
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
    _exact_dict(decoded, "decoded")
    _exact_int(address, "address", 1 << 512, -(1 << 512))
    path = []
    while True:
        require(address in decoded and len(path) < 40, "invalid arm edge")
        ins = decoded[address]
        path.append(ins)
        if ins.mnemonic in ("ret", "call") or (ins.mnemonic == "jmp" and ins.op_str == "r8"):
            return path
        address = int(ins.op_str, 0) if ins.mnemonic == "jmp" else address + ins.size


def analyze(body, jumps, rel, target, offsets):
    _exact_image_data(body, "body")
    if type(jumps) not in (list, tuple):
        raise ValueError("jumps must be an exact list or tuple")
    if type(rel) not in (list, tuple):
        raise ValueError("rel must be an exact list or tuple")
    _exact_image_data(target, "target")
    if type(offsets) not in (list, tuple):
        raise ValueError("offsets must be an exact list or tuple")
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
    _exact_bool(write, "write")
    _exact_tables()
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
