#!/usr/bin/env python3
"""Bind the node #115 readers of the ExchangeMisc scalar fields (stage 93).

Continues #6099 (ExchangeMisc field offsets, box +0x3908 in layout A and
+0x4478 in layout B) and #6023 (abci digest cadence). This tool binds:

1. a census of [reg+disp32] operands (no SIB) at the scalar fields aci (+0xc0),
   mtpt (+0xc8), pmc (+0xe8), tde (+0xf4) and tce (+0xf5) of ExchangeMisc, in
   both box layouts, with the function (FDE) holding each one;
2. aci: every reader divides the block height by it (`div`) and branches on a
   zero remainder, beside the freeze-height checks; the two step functions
   use it for the abci digest cadence of #6023; the dispatchers store it;
3. tce and tde: four handlers return error tag 0xdd when tce is clear and
   0xdc when tde is clear; when tce is set a u64 argument must lie in
   5..=10080 or the handler returns 0xd1;
4. pmc: a 12-byte date-time whose date dword 0xf6401a decodes as chrono
   NaiveDate 1970-01-01 (unset); begin_block A resets it to that value and,
   when it is set, adds 600.0 s through the #5861 time helpers.

The captured binary is not executed. objdump is not started.
"""
import argparse
import bisect
import json
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
from freeze_snapshot_115 import read_va

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-exchange-misc-readers-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

MISC_A, MISC_B = 0x3908, 0x4478
FIELDS = {'aci': 0xc0, 'mtpt': 0xc8, 'pmc': 0xe8, 'tde': 0xf4, 'tce': 0xf5}
EPOCH_DATE = 0xf6401a
F600 = (0x459568, 600.0)

FIXED = {
    # aci: height % aci in both steps (#6023 digest cadence)
    0x5a07f85: '488b8ec8390000',      # mov rcx, [rsi+0x39c8]   (A step 0x5a07ec0)
    0x5a07f9d: '48f7f1',              # div rcx
    0x5a087e5: '488b8e38450000',      # mov rcx, [rsi+0x4538]   (B step 0x5a08720)
    0x5a087fd: '48f7f1',              # div rcx
    0x59ec6a2: '488bb1c8390000',      # slow step wrapper 0x59ec200
    0x59ecf6b: '488bb0c8390000',
    0x5443d92: '488bb1c8390000',      # visor_abci_state writer 0x5443930
    0x5a6c918: '4c8b80c8390000',      # 0x5a6c8f0
    0x2d257bc: '488b8ec8390000',      # catch-up step 0x2d25620
    # aci / mtpt stores in the action dispatchers
    0x539337c: '49898dc8390000',      # A 0x538cd30
    0x539e19c: '49898d38450000',      # B 0x5397b50
    0x5392468: '498b4710',            # mov rax, [r15+0x10]
    0x539247f: '498985d0390000',      # A mtpt store
    0x539d29f: '49898540450000',      # B mtpt store
    # mtpt readers
    0x5aedd60: '498b87d0390000',
    0x5af2044: '498b8ed0390000',
    # tce / tde gates (handler 0x57c9f60)
    0x57c9f71: '80b9fd39000000',      # cmp byte [rcx+0x39fd], 0
    0x57c9f7e: '4c8d809fd8ffff',      # lea r8, [rax-0x2761]
    0x57c9f85: '4981f8a4d8ffff',      # cmp r8, -0x275c
    0x57c9f8e: '66c707d100',          # error 0xd1
    0x57c9f9c: '66c707dd00',          # error 0xdd
    0x57ca27c: '80b8fc39000000',      # cmp byte [rax+0x39fc], 0
    0x57ca419: '66c707dc00',          # error 0xdc
    # pmc in begin_block A 0x54b66b0
    0x54bfe3c: '41c787f839000000000000',
    0x54bfe47: '49c787f03900001a40f600',
    0x54c018d: '8b99f0390000',
    0x54c01a1: '81f21a40f600',
    0x54c01c6: 'f20f10059a93f9fa',
}
GATE_HANDLERS = (0x57c9f60, 0x57ca550, 0x57caa40, 0x57caf30)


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
    _exact_int(EPOCH_DATE, "epoch date", 1 << 512, -(1 << 512))
    _exact_tuple(F600, "f600")
    _exact_pinned(F600, "f600", allow_float=True)
    _exact_dict(FIELDS, "fields")
    _exact_pinned(FIELDS, "fields")
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_tuple(GATE_HANDLERS, "gate handlers")
    _exact_pinned(GATE_HANDLERS, "gate handlers")
    _exact_int(MISC_A, "misc a", 1 << 512, -(1 << 512))
    _exact_int(MISC_B, "misc b", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")

def fixed(data, va, expect):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(expect, "expect")
    if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
        raise ValueError(f'instruction at {va:#x} changed')


def text(data):
    _exact_image_data(data, "data")
    sec = next(s for s in sections(data) if s['name'] == '.text')
    return sec['address'], data[sec['offset']:sec['offset'] + sec['size']]


def census(data, disp):
    """[reg+disp32] operands (mod=10, rm!=4) carrying disp; returns operand-start addresses."""
    _exact_image_data(data, "data")
    _exact_int(disp, "disp", 1 << 512, -(1 << 512))
    base, code = text(data)
    hits = []
    for m in re.finditer(re.escape(struct.pack('<i', disp)), code):
        i = m.start()
        modrm = code[i - 1]
        if modrm >> 6 != 2 or modrm & 7 == 4:
            continue
        op = code[i - 2]
        if op in (0x8b, 0x89, 0x80, 0xc6, 0x88, 0x8a, 0xc7, 0x83, 0x81, 0x39, 0x3b, 0xb6):
            hits.append(base + i - 1)
    return hits


def frame_of(fdes):
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    o = sorted(fdes, key=lambda f: f['start'])
    st = [f['start'] for f in o]

    def f(va):
        i = bisect.bisect_right(st, va) - 1
        if i < 0 or not o[i]['start'] <= va < o[i]['end']:
            return None
        return o[i]['start']
    return f


def naive_date(v):
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    return v >> 13, (v >> 4) & 0x1ff


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    if struct.unpack('<d', read_va(data, F600[0], 8))[0] != F600[1]:
        raise ValueError('600.0 constant changed')
    if naive_date(EPOCH_DATE) != (1970, 1):
        raise ValueError('epoch date encoding changed')
    frame = frame_of(fdes)
    table = {}
    for name, off in FIELDS.items():
        row = {}
        for layout, base in (('A', MISC_A), ('B', MISC_B)):
            sites = census(data, base + off)
            row[layout] = {'offset': hex(base + off),
                           'sites': [hex(s) for s in sites],
                           'functions': sorted({hex(frame(s)) for s in sites if frame(s) is not None})}
        table[name] = row
    for h in GATE_HANDLERS:
        if hex(h) not in table['tce']['A']['functions'] + table['tce']['B']['functions']:
            raise ValueError('gate handler census changed')
    return {
        'target': RELATIVE, 'sha256': SHA256, 'task': 'RE-008', 'component': 'abci',
        'exchange_misc': {'A': hex(MISC_A), 'B': hex(MISC_B)},
        'census': table,
        'aci': 'height % aci at A step 0x5a07f85/0x5a07f9d and B step 0x5a087e5/0x5a087fd (digest cadence, #6023); '
               'also read by 0x59ec200, 0x5443930, 0x5a6c8f0, 0x2d25620 next to freeze-height checks; '
               'stored by dispatchers A 0x539337c / B 0x539e19c',
        'mtpt': 'stored by dispatchers A 0x539247f / B 0x539d29f after a < 0x0ccccccccccccccc check (0x5392468); '
                'read at 0x5aedd60 / 0x5af2044 and passed on; no compare against 1000 found',
        'tce_tde': {'handlers': [hex(h) for h in GATE_HANDLERS],
                    'tce_clear': 'error 0xdd (0x57c9f9c)', 'tde_clear': 'error 0xdc (0x57ca419)',
                    'range': 'u64 arg +0x48 must lie in 5..=10080 (lea -0x2761 / cmp -0x275c), else 0xd1'},
        'pmc': {'epoch_date': hex(EPOCH_DATE), 'decoded': '1970-01-01 (year<<13 | ordinal<<4 | flags)',
                'reset': '0x54bfe3c/0x54bfe47 in begin_block A', 'set_check': '0x54c01a1 xor 0xf6401a',
                'deadline': 'adds f64 %s s from %s' % (F600[1], hex(F600[0]))},
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    data = binary.read_bytes()
    _, fdes, _ = fde_extents(data)
    result = bind(data, fdes)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'evidence.json').write_bytes(render(result))
    return result


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, default=PACKET)
    p.add_argument('--check', action='store_true')
    a = p.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if a.check else None
    r = generate(output=a.out)
    if a.check and (a.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print(' '.join(f"{k}={len(v['A']['sites'])}+{len(v['B']['sites'])}" for k, v in r['census'].items()))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
