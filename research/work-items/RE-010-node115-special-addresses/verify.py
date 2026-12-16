#!/usr/bin/env python3
"""RE-010. Rebuild the class-exemption predicate and resolve its tables, loads and calls."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "src/action-dispatch/src/checks"
ITER = HERE.parent / "RE-021-scaled-precompile-route-115/iterator-cases.json"
CALLS = HERE.parent / "RE-010-node115-dispatch-admission/calls.tsv"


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
    _exact_int(KEYS, "keys", 1 << 512, -(1 << 512))
    _exact_list(KEY_ARGS, "key args")
    _exact_pinned(KEY_ARGS, "key args")
    _exact_list(MAIN_ARGS, "main args")
    _exact_pinned(MAIN_ARGS, "main args")
    _exact_int(SPECIAL, "special", 1 << 512, -(1 << 512))
    _exact_int(WITHIN, "within", 1 << 512, -(1 << 512))

def load(name, path):
    _exact_str(name, "name")
    _exact_path(path, "path")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


d = load("dispatch_switches_115", HERE.parent / "RE-010-node115-dispatch-switches/verify.py")
ranges = load("class_ranges_115", HERE / "ranges.py")
require = d.require
KEYS = 0x4200a50
SPECIAL = 0x4200710
WITHIN = 0x4200d90
METHODS = {
    KEYS: ("special_keys", "_ZN4keys7address17h", 825),
    SPECIAL: ("special_address", "_ZN7classes7special18is_special_address17h", 690),
    WITHIN: ("special_range", "_ZN7classes7special6within17h", 249),
}
TABLES = {KEYS: (0x7c7548, 30), WITHIN: (ranges.TABLE, 6)}
FLAGS = ["rustc", "+1.95.0", *d.FLAGS]
KEY_ARGS = ["--crate-name", "keys", "--crate-type", "rlib", "-Ccodegen-units=1",
            "--emit=obj=known.o,link=libkeys.rlib", "keys.rs"]
MAIN_ARGS = ["--crate-name", "classes", "--crate-type", "bin", "--emit=obj",
             "-Ccodegen-units=16", "-Clto=thin", "--extern", "keys=libkeys.rlib", "main.rs"]


def rebuild(sources):
    if type(sources) not in (list, tuple):
        raise ValueError("sources must be an exact list or tuple")
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp)
        for path in sources:
            (folder / path.name).write_bytes(path.read_bytes())
        for args in (KEY_ARGS, MAIN_ARGS):
            subprocess.run([*FLAGS, *args], check=True, cwd=folder)
        objects = [folder / "known.o", *folder.glob("classes.classes.*.rcgu.o")]
        result = {}
        for path in objects:
            obj = d.Object(path.read_bytes())
            for symbol, section, pos, size in obj.functions:
                for start, (_, prefix, _) in METHODS.items():
                    if not symbol.startswith(prefix):
                        continue
                    text = ".text." + symbol
                    body = obj.data[text]
                    require(obj.sections[section]["name"] == text and pos == 0 and size == len(body)
                            and start not in result, "source extent")
                    table, fields = [], []
                    if start in TABLES:
                        rodata = ".rodata." + symbol
                        require(obj.data[rodata] == bytes(4*TABLES[start][1]), "table width")
                        for off, kind, name, ad in obj.relocations(rodata):
                            require((off, kind, name) == (4*len(table), 2, text), "table relocation")
                            table.append(ad-off)
                    for off, info, ad in struct.iter_unpack("<QQq", obj.data[".rela" + text]):
                        name, idx, value, _ = obj.symbols[info >> 32]
                        field = dict(offset=off, kind=info & 0xffffffff, width=4,
                                     addend=ad, symbol=name)
                        if start == KEYS and name != ".rodata." + symbol:
                            section_name = obj.sections[idx]["name"]
                            require(section_name.startswith(".rodata."), "source literal section")
                            literal = obj.data[section_name][value:value+16]
                            require(len(literal) == 16, "short source literal")
                            field.update(section=section_name, value=value, literal=literal.hex())
                        else:
                            require(value == 0, "unexpected nonzero symbol")
                        fields.append(field)
                    result[start] = symbol, body, table, fields
        require(result.keys() == METHODS.keys(), "function set")
        return result


def data(image, addr, size):
    _exact_obj(image, "image")
    _exact_int(addr, "addr", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    off = image.offset(addr)
    return image.blob[off:off+size]


def links(image):
    _exact_obj(image, "image")
    for slot, target in [(0x64e7a98, SPECIAL), (0x64e7140, KEYS)]:
        require(image.relative().get(slot) == target, "relative slot")
    imp, = [(kind, add, symbol) for pos, kind, add, symbol in image.relocations()
            if pos == ranges.SLOT]
    require(imp[:2] == (6, 0), "expected GLOB_DAT")
    sym = image.named[".dynsym"]["offset"] + 24*imp[2]
    at = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, sym)[0]
    require(image.blob[at:at+7] == b"memcmp\0", "memcmp import")
    start, end = image.exact_fde(0x2c206b0)
    op = d.decode(data(image, start, end-start), start)[0x2c2093a]
    require(op.mnemonic == "call" and d.dest(op) == 0x64e7a98, "class call")
    calls = []
    with CALLS.open() as f:
        for row in csv.DictReader(f, delimiter="\t"):
            require(int(row["arm"]) == len(calls), "arm order")
            va, = [int(q.split(">")[0], 16) for q in row["calls_va_to_target"].split()
                   if q.endswith(">0x2c206b0")]
            a, b = image.exact_fde(int(row["start"], 16))
            code = data(image, a, b-a)
            require(d.digest(code) == row["sha256"] and b == int(row["end"], 16), "wrapper")
            op = d.decode(code, a)[va]
            require(op.mnemonic == "call" and d.dest(op) == start, "central class check")
            calls.append(va)
    require(len(calls) == 92, "incomplete central set")
    return dict(central_calls=calls, check=start, call=0x2c2093a,
                slots={"0x64e7a98": SPECIAL, "0x64e7140": KEYS, "0x64dfb50": "memcmp"})


def operands(code, start):
    _exact_image_data(code, "code")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    instructions = d.decode(code, start)
    sites = {}
    for at, ins in instructions.items():
        if "rip" in ins.op_str or (ins.mnemonic == "jmp" and ins.op_str == hex(WITHIN)):
            field = at + ins.size - 4
            dst = field + 4 + struct.unpack_from("<i", ins.bytes, ins.size-4)[0]
            sites[field-start] = (ins.mnemonic, dst)
    return instructions, sites


def check_fields(start, body, target, fields, symbols):
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_image_data(body, "body")
    _exact_image_data(target, "target")
    if type(fields) not in (list, tuple):
        raise ValueError("fields must be an exact list or tuple")
    if type(symbols) not in (list, tuple):
        raise ValueError("symbols must be an exact list or tuple")
    source, source_sites = operands(body, start)
    ops, sites = operands(target, start)
    if start == SPECIAL:
        # The unlinked PLT32 tail jump has a zero displacement.
        end = start + len(body)
        require(source[end-5].bytes == b"\xe9" + bytes(4), "unlinked tail")
        source_sites[len(body)-4] = ("jmp", end)
        require(ops[0x420073d].op_str == "r15" and ops[0x420073d].mnemonic == "call",
                "enumerator call")
    count = {KEYS: 30, SPECIAL: 12, WITHIN: 4}[start]
    require(len(sites) == len(fields) == count and [f["offset"] for f in fields] ==
            list(source_sites), "relocation count or positions")
    if start != WITHIN:
        require(sites.keys() == source_sites.keys(), "relocation positions")
    links = []
    for field, (off, (op, va)) in zip(fields, sites.items(), strict=True):
        pos = field["offset"]
        require(field["width"] == 4 and field["addend"] == -4 and body[pos:pos+4] == bytes(4)
                and source_sites[pos][0] == op, "relocation shape")
        symbol = field["symbol"]
        if op == "lea":
            require(start in TABLES and va == TABLES[start][0], "jump table address")
            expected = (2, ".rodata." + symbols[start])
        elif op in ("movdqa", "movdqu"):
            require(start == KEYS and data_literal(field, va, op), "literal reference")
            expected = (2, symbol)
        elif op == "call":
            require(va == ranges.SLOT, "compare slot")
            expected = (9, "memcmp")
        elif op == "mov":
            require(start == SPECIAL and va == 0x64e7140, "enumerator slot")
            expected = (9, symbols[KEYS])
        else:
            require(start == SPECIAL and op == "jmp" and va == WITHIN, "tail destination")
            expected = (4, symbols[WITHIN])
        require((field["kind"], symbol) == expected, "relocation symbol")
        links.append([off, op, va])
    return ops, source, links


def data_literal(field, va, op):
    _exact_dict(field, "field")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(op, "op")
    if op == "movdqa":
        require(va % 16 == 0, "unaligned vector")
    return (field["symbol"].startswith((".LCPI", ".rodata..Lanon.")) and
            field["section"].startswith(".rodata.") and len(bytes.fromhex(field["literal"])) == 16)


def key_cases(image, table, ops, fields, references):
    _exact_obj(image, "image")
    if type(table) not in (list, tuple):
        raise ValueError("table must be an exact list or tuple")
    _exact_dict(ops, "ops")
    if type(fields) not in (list, tuple):
        raise ValueError("fields must be an exact list or tuple")
    if type(references) not in (list, tuple):
        raise ValueError("references must be an exact list or tuple")
    require(len(references) == len(table) == 30, "case count")
    loads = {field["offset"]: field for field in fields if "literal" in field}
    cases = []
    for index, (case, ref) in enumerate(zip(table, references, strict=True)):
        at = TABLES[KEYS][0] + 4*index
        require(ref["index"] == index and ref["table_entry_va"] == hex(at)
                and ref["table_entry_hex"] == data(image, at, 4).hex()
                and ref["case_va"] == hex(case), "iterator order")
        first = ops[case]
        pos = case + first.size
        if first.mnemonic == "pcmpeqd":
            require(first.op_str == "xmm0, xmm0", "ones")
            value, addr = bytes([255])*16, None
        else:
            require(first.mnemonic in ("movdqa", "movdqu"), "address load")
            addr = pos + struct.unpack_from("<i", first.bytes, first.size-4)[0]
            value = data(image, addr, 16)
            require(loads.pop(pos-4-KEYS)["literal"] == value.hex(), "literal value")
        store = ops[pos]
        tail = ops[pos + store.size]
        require(store.bytes == bytes.fromhex("660f7f4424e8") and tail.bytes[:4] ==
                bytes.fromhex("c74424f8") and tail.size == 8, "address construction")
        key = (value + tail.bytes[4:]).hex()
        require(ref["key_hex"] == key and ref["first_16_va"] == (hex(addr) if addr else None)
                and ref["case_bytes_hex"] == (first.bytes + store.bytes + tail.bytes).hex(),
                "key differs from independent extraction")
        cases.append(dict(index=index, case=case, first_16=addr, key=key))
    require(not loads, "unused literal")
    return cases


def verify(write=False, compile_again=False):
    _exact_bool(write, "write")
    _exact_bool(compile_again, "compile_again")
    _exact_tables()
    image = d.read_target(d.NODE.read_bytes())
    dynamic = links(image)
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    sources = [HERE / "main.rs", SRC / "keys.rs", SRC / "special.rs"]
    if write or compile_again:
        objects = rebuild(sources)
    else:
        raw = bytes.fromhex(raw_path.read_text())
        objects = {}
        for item in json.loads(record_path.read_text())["records"]:
            pos = item["source_offset"]
            objects[item["start"]] = (item["source_symbol"], raw[pos:pos+item["source_bytes"]],
                                      item["source_table_offsets"], item["relocations"])
    symbols = {a: row[0] for a, row in objects.items()}
    records, raw = [], bytearray()
    for start, (name, prefix, size) in METHODS.items():
        _, end = image.exact_fde(start)
        target = data(image, start, end-start)
        symbol, body, table, fields = objects[start]
        require(symbol.startswith(prefix) and end-start == size, "extent or symbol")
        ops, source, destinations = check_fields(start, body, target, fields, symbols)
        extra = {}
        if start in TABLES:
            base, n = TABLES[start]
            entries = [base + x for x, in struct.iter_unpack("<i", data(image, base, 4*n))]
            derived = [start + x for x in table]
            require(len(derived) == n and all(a in ops for a in entries)
                    and all(a in source for a in derived), "table boundary")
            extra.update(table_va=base, target_entries=entries)
            if start == KEYS:
                require(entries == derived, "jump order")
                extra["cases"] = key_cases(image, entries, ops, fields, json.loads(ITER.read_text()))
            else:
                traces, skipped = ranges.run(target, ops, entries)
                other, unused = ranges.run(body, source, derived)
                require(traces == other and skipped == [0x4200df5, 0x4200df7] and not unused,
                        "range traces or coverage")
                extra.update(comparisons=traces, target_unreached=skipped, source_unreached=unused)
        if start == WITHIN:
            require(len(body) == 248, "range extent changed")
            result = dict(status="extent-mismatch", source_bytes=len(body), target_bytes=size,
                          relocation_qualified=False)
            print(name, len(body), "versus", size, "bytes. 42 paired range traces")
        else:
            result = d.compare(body, target, fields)
            require(result["relocation_qualified"], "instruction mismatch")
            print(name, hex(start), "raw", result["raw_equal_bytes"], "/", size,
                  "non-relocation", result["non_relocation_bytes"], "fields", len(fields))
        records.append(dict(name=name, start=start, end=end, file_offset=image.offset(start),
                            target_body_sha256=d.digest(target), source_symbol=symbol,
                            source_body_sha256=d.digest(body), source_offset=len(raw),
                            source_bytes=len(body), relocations=fields, source_table_offsets=table,
                            target_operands=destinations, comparison=result, **extra))
        raw.extend(body)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, keys=KEY_ARGS, main=MAIN_ARGS,
                  capstone=d.capstone.__version__, dynamic=dynamic,
                  inputs={str(p.relative_to(ROOT)): d.digest(p.read_bytes())
                          for p in [*sources, CALLS, ITER]}, records=records)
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
    args = parser.parse_args()
    verify(args.write, args.rebuild)
