#!/usr/bin/env python3
"""Verify the pinned #115 link-staking finalize unwind evidence; static reads only."""
import argparse
import copy
import hashlib
import importlib.util
import json
import platform
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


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
    _exact_path(HERE, "here")
    _exact_str(PIN, "pin")
    _exact_path(ROOT, "root")
    _exact_int(X86_OP_IMM, "x86 op imm", 1 << 512, -(1 << 512))
    _exact_int(X86_OP_MEM, "x86 op mem", 1 << 512, -(1 << 512))
    _exact_int(X86_REG_RIP, "x86 reg rip", 1 << 512, -(1 << 512))

def require(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    if not condition:
        raise ValueError(message)


def uleb(raw, cursor):
    _exact_image_data(raw, "raw")
    _exact_int(cursor, "cursor", 1 << 512, -(1 << 512))
    value = shift = 0
    for _ in range(10):
        require(cursor < len(raw), "truncated LSDA ULEB128")
        byte = raw[cursor]
        cursor += 1
        value |= (byte & 0x7f) << shift
        if byte < 0x80:
            return value, cursor
        shift += 7
    raise ValueError("overlong LSDA ULEB128")


def decode_lsda(raw, base, end):
    _exact_image_data(raw, "raw")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    require(len(raw) >= 5, "short LSDA")
    cursor = 0
    lpstart_encoding = raw[cursor]
    cursor += 1
    require(lpstart_encoding == 0xff, "unsupported LPStart encoding")
    type_encoding = raw[cursor]
    cursor += 1
    type_table_base_offset = None
    if type_encoding != 0xff:
        require(type_encoding == 0x9b, "unsupported type-table encoding")
        type_offset, cursor = uleb(raw, cursor)
        type_table_base_offset = cursor - 1 + type_offset
    callsite_encoding = raw[cursor]
    cursor += 1
    require(callsite_encoding == 0x01, "unsupported call-site encoding")
    table_length, cursor = uleb(raw, cursor)
    table_end = cursor + table_length
    require(table_end <= len(raw), "call-site table outside retained LSDA bytes")
    entries = []
    while cursor < table_end:
        start, cursor = uleb(raw, cursor)
        length, cursor = uleb(raw, cursor)
        landing, cursor = uleb(raw, cursor)
        action, cursor = uleb(raw, cursor)
        lo, hi = base + start, base + start + length
        require(base <= lo <= hi <= end, "call-site range outside FDE")
        require(landing == 0 or base <= base + landing < end, "landing pad outside FDE")
        entries.append([hex(lo), hex(hi), hex(base + landing) if landing else None, action])
    require(cursor == table_end, "call-site table length mismatch")
    if type_table_base_offset is None:
        require(table_end == len(raw), "unexpected bytes after table without type table")
    else:
        require(table_end <= type_table_base_offset <= len(raw), "type table base outside retained LSDA")
    return {
        "lpstart_encoding": lpstart_encoding,
        "type_encoding": type_encoding,
        "type_table_base_offset": type_table_base_offset,
        "callsite_encoding": callsite_encoding,
        "callsite_table_end_offset": table_end,
        "entries": entries,
    }


def load_image(data):
    _exact_image_data(data, "data")
    helper_path = ROOT / "research/work-items/RE-001-node115-registry-row-labels/verify.py"
    spec = importlib.util.spec_from_file_location("node115_static_elf_helper", helper_path)
    require(spec is not None and spec.loader is not None, "missing pinned ELF helper")
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper.Image(data), helper


def decode_window(image, decoder, window):
    _exact_obj(image, "image")
    _exact_obj(decoder, "decoder")
    _exact_dict(window, "window")
    start, end = int(window["start"], 16), int(window["end"], 16)
    raw = image.get(start, end - start)
    require(hashlib.sha256(raw).hexdigest() == window["sha256"], "window digest: " + window["name"])
    decoded = list(decoder.disasm(raw, start))
    rows = [[hex(row.address), row.bytes.hex(), row.mnemonic + " " + row.op_str] for row in decoded]
    require(rows and rows[0][0] == hex(start), "window start boundary: " + window["name"])
    require(int(rows[-1][0], 16) + len(bytes.fromhex(rows[-1][1])) == end,
            "window end boundary: " + window["name"])
    require(rows == window["rows"], "decoded rows: " + window["name"])
    return decoded


def verify_packet(data, packet):
    _exact_image_data(data, "data")
    _exact_dict(packet, "packet")
    _exact_tables()
    require(capstone.__version__ == "5.0.7", "use recorded Capstone 5.0.7")
    require(len(data) == packet["target_size"], "target size")
    require(hashlib.sha256(data).hexdigest() == PIN == packet["target_sha256"], "target SHA-256")
    image, helper = load_image(data)
    _, fdes = helper.eh_frame_records(data, image.sections)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    actual_fdes = {}
    for expected in packet["fdes"]:
        start = int(expected["start"], 16)
        matches = [f for f in fdes if f["start"] == start]
        require(len(matches) == 1, "unique FDE start: " + expected["role"])
        fde = matches[0]
        observed = {
            "role": expected["role"],
            "start": hex(fde["start"]),
            "end": hex(fde["end"]),
            "lsda": hex(fde["lsda"]) if fde["lsda"] is not None else None,
        }
        require(observed == expected, "FDE identity/LSDA: " + expected["role"])
        actual_fdes[expected["role"]] = fde

    windows = {window["name"]: decode_window(image, decoder, window)
               for window in packet["windows"]}
    require(len(windows) == len(packet["windows"]), "duplicate instruction window")

    parsed_lsdas = {}
    for expected in packet["lsdas"]:
        raw = image.get(int(expected["address"], 16), expected["length"])
        require(raw.hex() == expected["raw_hex"], "LSDA bytes: " + expected["role"])
        require(hashlib.sha256(raw).hexdigest() == expected["sha256"],
                "LSDA digest: " + expected["role"])
        fde = actual_fdes[expected["role"]]
        observed = decode_lsda(raw, fde["start"], fde["end"])
        for key in ("lpstart_encoding", "type_encoding", "type_table_base_offset",
                    "callsite_encoding", "callsite_table_end_offset", "entries"):
            require(observed[key] == expected[key], "LSDA " + key + ": " + expected["role"])
        parsed_lsdas[expected["role"]] = observed["entries"]

    # Direct call edges must resolve to the independently retained target VA.
    for call in packet["direct_calls"]:
        insns = [row for rows in windows.values() for row in rows
                 if row.address == int(call["site"], 16)]
        require(len(insns) == 1, "unique direct call instruction: " + call["role"])
        row = insns[0]
        require(row.mnemonic == "call" and len(row.operands) == 1
                and row.operands[0].type == X86_OP_IMM
                and row.operands[0].imm == int(call["target"], 16),
                "direct call target: " + call["role"])

    # The wrapper's indirect call resolves through a pinned R_X86_64_RELATIVE slot.
    indirect = packet["indirect_call"]
    rows = [row for values in windows.values() for row in values
            if row.address == int(indirect["site"], 16)]
    require(len(rows) == 1 and rows[0].mnemonic == "call", "wrapper indirect call")
    rip_mem = [op for op in rows[0].operands if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP]
    require(len(rip_mem) == 1, "wrapper RIP-relative call slot")
    slot = rows[0].address + rows[0].size + rip_mem[0].mem.disp
    require(slot == int(indirect["slot"], 16), "wrapper call slot address")
    relocation = image.relocs().get(slot)
    require(relocation is not None and relocation[0] & 0xffffffff == indirect["type"]
            and relocation[1] == int(indirect["target"], 16), "wrapper call relocation target")

    # The first and second upserts use the same descriptor and are adjacent
    # normal-path calls. No conditional edge in this retained interval rolls back write one.
    finalize_rows = windows["finalize_two_writes"]
    at = {row.address: row for row in finalize_rows}
    first, second = int("0x46a0288", 16), int("0x46a02b6", 16)
    require(at[first - 3].mnemonic == "mov" and at[first - 3].op_str == "rsi, r13",
            "first upsert descriptor argument")
    require(at[second - 3].mnemonic == "mov" and at[second - 3].op_str == "rsi, r13",
            "second upsert descriptor argument")
    between = [row for row in finalize_rows if first < row.address < second]
    require(not any(row.mnemonic.startswith("j") or row.mnemonic.startswith("ret") for row in between),
            "unexpected branch/return between normal upserts")

    # These exact call sites have no local LSDA landing pad/action. The writer's
    # conversion calls do have cleanup pads, verified in the linked packet.
    for site in packet["unwind_sites"]:
        require(actual_fdes[site["owner"]]["lsda"] is not None, "missing expected caller LSDA")
        rows = parsed_lsdas[site["owner"]]
        matches = [entry for entry in rows if int(entry[0], 16) <= int(site["site"], 16) < int(entry[1], 16)]
        require(len(matches) == 1, "unique call-site LSDA row: " + site["role"])
        _, _, landing, action = matches[0]
        require(landing == site["landing_pad"] and action == site["action"],
                "call-site cleanup/action: " + site["role"])

    return {
        "target_sha256": PIN,
        "target_size": len(data),
        "fdes_checked": len(packet["fdes"]),
        "instruction_windows": len(packet["windows"]),
        "lsda_tables": len(packet["lsdas"]),
        "direct_calls_checked": len(packet["direct_calls"]),
        "indirect_calls_checked": 1,
        "exception_sites_checked": len(packet["unwind_sites"]),
        "scope": "selected static call and unwind metadata only; no runtime or outer-transaction claim",
    }


def self_test(data, packet):
    _exact_image_data(data, "data")
    _exact_dict(packet, "packet")
    controls = [
        ("changed second writer target", lambda p: p["direct_calls"][1].update(target="0x3ce1081")),
        ("false finalizer LSDA", lambda p: p["fdes"][0].update(lsda="0x3001e8")),
        ("false parent landing pad", lambda p: p["lsdas"][2]["entries"][2].__setitem__(2, "0x553703b")),
        ("changed wrapper relocation", lambda p: p["indirect_call"].update(target="0x469fe91")),
    ]
    rejected = []
    for label, mutate in controls:
        altered = copy.deepcopy(packet)
        mutate(altered)
        try:
            verify_packet(data, altered)
        except (ValueError, KeyError, IndexError):
            rejected.append(label)
        else:
            raise ValueError("self-test accepted " + label)
    return rejected


def write_manifest(packet=HERE):
    _exact_path(packet, "packet")
    names = sorted(p.name for p in packet.iterdir() if p.is_file() and p.name != "MANIFEST.sha256")
    lines = [f"{hashlib.sha256((packet / name).read_bytes()).hexdigest()}  {name}" for name in names]
    (packet / "MANIFEST.sha256").write_text("\n".join(lines) + "\n")


def verify_manifest():
    path = HERE / "MANIFEST.sha256"
    require(path.is_file(), "missing MANIFEST.sha256")
    entries = {}
    for line in path.read_text().splitlines():
        digest, name = line.split("  ", 1)
        require(name not in entries, "duplicate manifest name")
        entries[name] = digest
    names = sorted(p.name for p in HERE.iterdir() if p.is_file() and p.name != "MANIFEST.sha256")
    require(sorted(entries) == names, "manifest file set")
    for name in names:
        require(hashlib.sha256((HERE / name).read_bytes()).hexdigest() == entries[name],
                "manifest digest: " + name)


def compare_retained(summary, retained):
    """Python's patch version is historical provenance, not a byte result."""
    _exact_dict(summary, "summary")
    _exact_dict(retained, "retained")
    def stable(row):
        return {key: value for key, value in row.items() if key != "python"}
    require(stable(summary) == stable(retained), "retained verification differs")
    return ({"retained_python": retained["python"], "current_python": summary["python"]}
            if summary["python"] != retained["python"] else {})


def main():
    _exact_tables()
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    parser.add_argument("--write", action="store_true", help="write verification.json and MANIFEST.sha256")
    parser.add_argument("--out", type=Path, default=HERE,
                        help="separate directory for current-host verification output")
    args = parser.parse_args()
    packet = json.loads((HERE / "records.json").read_text())
    data = args.target.read_bytes()
    summary = verify_packet(data, packet)
    summary["corruptions_rejected"] = self_test(data, packet)
    summary["python"] = platform.python_version()
    summary["capstone"] = capstone.__version__
    retained = json.loads((HERE / "verification.json").read_text())
    if args.write:
        require(args.out.resolve() != HERE.resolve() or summary == retained,
                "preserve historical verification provenance; use --write --out with a separate directory")
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "verification.json").write_text(json.dumps(summary, indent=2) + "\n")
        write_manifest(args.out)
    else:
        verify_manifest()
        summary.update(compare_retained(summary, retained))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, IndexError) as error:
        print(f"staking-finalize-unwind: {error}", file=sys.stderr)
        raise SystemExit(1)
