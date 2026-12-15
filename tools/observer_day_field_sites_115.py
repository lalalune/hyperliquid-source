#!/usr/bin/env python3
"""Classify the node #115 [reg+0x208] / [reg+0x218] census sites left open by #5952.

#5952 listed 30 disp32 operands at +0x208 or +0x218 (non-rsp base) inside the
77 functions that call the observer record slot 0x64e1010 or the observer
constructor slot 0x64e1020. It named 7 of them (the record entry, the
constructor and two spot checks). This tool pins the other 23 and sorts them
into five shapes:

A. 0x2f19520 (2 sites): a wrapper that builds one observer named
   "handle_request_rate_limiter" through the constructor slot, moves it to
   rbx+0x8 behind a zero tag byte, and stores 6000 at rbx+0x200 (observer
   +0x1f8) and 1 at rbx+0x268. The two operands are 16-byte stores of the
   moved observer's +0x200..+0x21f.
B. 0x2bdf8f0, 0x54a9c70, 0x54b66b0 (5 sites): `mov rdx, [rax+0x208]` where rax
   is loaded through `add rax, 0x110` / `mov rax, [rax]`, or the lazy-init
   slot 0x64e4e70; rdx is then raised to at least (r13 == -1).
C. 0x2bdf8f0, 0x54a9c70, 0x54b66b0 (3 sites): `mov rax, [r14+0x218]` with r14
   = [rsp+0x18], compared with 0x8000000000000000; the same base holds fields
   at +0x9d8 or +0x1548.
D. 0x2cc1120 (6 sites): the function's state (fields at +0xfb0..+0xfbc) keeps
   a begin/end pair of u32 items at +0x208/+0x210 and a pointer at +0x218.
E. 0x422abf0 (7 sites): a 32-byte field at +0x208 is read whole and reset to
   (0, 8, 0, 0) in three places.

Only A has an observer base; its operands are part of a whole-object move.
B to E do not match the observer layout (#5946, #5952: +0x208 a u64 count,
+0x210 an f64 sum, +0x218 an f64 constant). The census shape is unchanged
from #5952.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import bisect
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-observer-day-field-sites-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

RECORD, RECORD_SLOT = 0x1547530, 0x64e1010
CONSTRUCTOR, CONSTRUCTOR_SLOT = 0x1548bb0, 0x64e1020
LAZY_SLOT = 0x64e4e70
NAME = (0x644408, b'handle_request_rate_limiter')

# #5952 already named these 7 (record entry, constructor, two spot checks).
NAMED_BY_5952 = {0x1547732, 0x1547740, 0x1548dd6, 0x15ed69e, 0x422acd2, 0x422ace0, 0x422acee}

# ModRM address -> (shape, instruction address)
SITES = {
    0x2f195a9: ('A', 0x2f195a7), 0x2f195b0: ('A', 0x2f195ae),
    0x2be19dd: ('B', 0x2be19db), 0x2be1a3c: ('B', 0x2be1a3a), 0x2be43ac: ('B', 0x2be43aa),
    0x54abe52: ('B', 0x54abe50), 0x54b87c9: ('B', 0x54b87c7),
    0x2be5ec8: ('C', 0x2be5ec6), 0x54b07f8: ('C', 0x54b07f6), 0x54bce47: ('C', 0x54bce45),
    0x2cc3a70: ('D', 0x2cc3a6e), 0x2cc80fd: ('D', 0x2cc80fb), 0x2cc811c: ('D', 0x2cc811a),
    0x2cc82c7: ('D', 0x2cc82c5), 0x2cc82d3: ('D', 0x2cc82d1), 0x2cc8b73: ('D', 0x2cc8b71),
    0x422ad09: ('E', 0x422ad06), 0x422ad48: ('E', 0x422ad46), 0x422ad64: ('E', 0x422ad62),
    0x422bddc: ('E', 0x422bdda), 0x422bdf7: ('E', 0x422bdf4), 0x422c27e: ('E', 0x422c27c),
    0x422c297: ('E', 0x422c295),
}

FIXED = {
    # A: 0x2f19520 builds one observer and moves it to rbx+0x8
    0x2f1952e: '4889fb',                      # mov rbx, rdi             (output)
    0x2f19543: 'b91b000000',                  # mov ecx, 27              (name length)
    0x2f19553: '48c7042401000000',            # mov qword [rsp], 1       (observer +0x0)
    0x2f1955b: '48b80000000000000040',        # movabs rax, 2.0
    0x2f19565: '4889442408',                  # mov [rsp+8], rax         (observer +0x8)
    0x2f19579: 'baf8010000',                  # mov edx, 0x1f8           (save observer +0x0..+0x1f8)
    0x2f195a7: '0f118308020000',              # movups [rbx+0x208], xmm0 (observer +0x200)
    0x2f195ae: '0f118b18020000',              # movups [rbx+0x218], xmm1 (observer +0x210)
    0x2f195e6: 'baf8010000',                  # mov edx, 0x1f8           (restore at rsp+7)
    0x2f195f1: 'c60300',                      # mov byte [rbx], 0        (tag)
    0x2f195f4: '488d7b01',                    # lea rdi, [rbx+1]
    0x2f195fb: 'baff010000',                  # mov edx, 0x1ff           (rbx+0x8 = observer +0x0)
    0x2f19603: '48c78300020000' + '70170000',  # mov qword [rbx+0x200], 6000 (observer +0x1f8)
    0x2f1960e: '48c78368020000' + '01000000',  # mov qword [rbx+0x268], 1
    # B: rax from the lazy path, then [rax+0x208]
    0x2be19a7: '480510010000', 0x2be1a20: '480510010000', 0x2be4399: '480510010000',
    0x54abe1c: '480510010000', 0x54b8793: '480510010000',   # add rax, 0x110
    0x2be19db: '488b9008020000', 0x2be1a3a: '488b9008020000', 0x2be43aa: '488b9008020000',
    0x54abe50: '488b9008020000', 0x54b87c7: '488b9008020000',  # mov rdx, [rax+0x208]
    # C: r14 = [rsp+0x18]; [r14+0x218] vs 0x8000000000000000
    0x2be5e95: '4c8b742418', 0x54b07c5: '4c8b742418', 0x54bce14: '4c8b742418',
    0x2be5ea9: '49899ed8090000', 0x54b07d9: '49899e48150000', 0x54bce28: '49899ed8090000',
    0x2be5ec6: '498b8618020000', 0x54b07f6: '498b8618020000', 0x54bce45: '498b8618020000',
    0x2be5ecd: '48b90000000000000080', 0x54b07fd: '48b90000000000000080',
    0x54bce4c: '48b90000000000000080',
    # D: 0x2cc1120 state
    0x2cc3a66: '410fb687b00f0000',            # movzx eax, byte [r15+0xfb0]
    0x2cc3a6e: '498d9718020000',              # lea rdx, [r15+0x218]
    0x2cc80f7: '488d0c88',                    # lea rcx, [rax+rcx*4]   (end of u32 items)
    0x2cc80fb: '49898708020000',              # mov [r15+0x208], rax
    0x2cc8102: '49898f10020000',              # mov [r15+0x210], rcx
    0x2cc8116: '488b1c24',                    # mov rbx, [rsp]
    0x2cc811a: '48898b08020000',              # mov [rbx+0x208], rcx   (begin + 4)
    0x2cc8123: '8983b80f0000',                # mov [rbx+0xfb8], eax
    0x2cc82ae: '488b3424',                    # mov rsi, [rsp]
    0x2cc82b8: '488d86bc0f0000',              # lea rax, [rsi+0xfbc]
    0x2cc82c5: '488d8e18020000',              # lea rcx, [rsi+0x218]
    0x2cc82d1: '48898618020000',              # mov [rsi+0x218], rax   (pointer)
    0x2cc8b6d: '488b0c24',                    # mov rcx, [rsp]
    0x2cc8b71: '488b8108020000',              # mov rax, [rcx+0x208]
    0x2cc8b78: '488b8910020000',              # mov rcx, [rcx+0x210]
    # E: 0x422abf0 32-byte field reset to (0, 8, 0, 0)
    0x422accc: '488b0424', 0x422bdd6: '488b0424', 0x422c278: '488b0424',   # mov rax, [rsp]
    0x422acec: '48c78008020000' + '00000000', 0x422bdda: '48c78008020000' + '00000000',
    0x422c27c: '48c78008020000' + '00000000',                                # +0x208 = 0
    0x422acf7: '48c78010020000' + '08000000', 0x422bde5: '48c78010020000' + '08000000',
    0x422c287: '48c78010020000' + '08000000',                                # +0x210 = 8
    0x422ad06: '660f118018020000', 0x422bdf4: '660f118018020000',            # movupd [rax+0x218]
    0x422c295: '0f118018020000',                                             # movups [rax+0x218]
    0x422ad46: '488bb308020000', 0x422ad52: '488b8b10020000', 0x422ad62: '488b9318020000',
}
RIP_REFS = (
    # (instruction va, prefix length, length, target)
    (0x2f19531, 3, 7, NAME[0]),
    (0x2f1954d, 2, 6, CONSTRUCTOR_SLOT),
    (0x2be19cd, 2, 6, LAZY_SLOT), (0x2be1a28, 2, 6, LAZY_SLOT), (0x2be43a1, 2, 6, LAZY_SLOT),
    (0x54abe42, 2, 6, LAZY_SLOT), (0x54b87b9, 2, 6, LAZY_SLOT),
)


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
        if not -(1 << 63) <= value <= (1 << 64):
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



def _exact_tables():
    _exact_int(CONSTRUCTOR, "constructor", 1 << 64, -(1 << 63))
    _exact_int(CONSTRUCTOR_SLOT, "constructor slot", 1 << 64, -(1 << 63))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(LAZY_SLOT, "lazy slot", 1 << 64, -(1 << 63))
    _exact_tuple(NAME, "name")
    _exact_pinned(NAME, "name")
    _exact_set(NAMED_BY_5952, "named by 5952")
    _exact_pinned(NAMED_BY_5952, "named by 5952")
    _exact_path(PACKET, "packet")
    _exact_int(RECORD, "record", 1 << 64, -(1 << 63))
    _exact_int(RECORD_SLOT, "record slot", 1 << 64, -(1 << 63))
    _exact_str(RELATIVE, "relative")
    _exact_tuple(RIP_REFS, "rip refs")
    _exact_pinned(RIP_REFS, "rip refs")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_dict(SHAPES, "shapes")
    _exact_pinned(SHAPES, "shapes")
    _exact_dict(SITES, "sites")
    _exact_pinned(SITES, "sites")
    _exact_path(TARGET, "target")

def read_va(data, va, size):
    _exact_data_mutable(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    _exact_tables()
    matches = [s for s in sections(data)
               if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = matches[0]['offset'] + va - matches[0]['address']
    return data[off:off + size]


def text(data):
    _exact_data_mutable(data)
    _exact_tables()
    sec = next(s for s in sections(data) if s['name'] == '.text')
    return sec['address'], data[sec['offset']:sec['offset'] + sec['size']]


def slot_calls(data, slot):
    _exact_data_mutable(data)
    _exact_int(slot, "slot", 1 << 128, -(1 << 128))
    _exact_tables()
    base, code = text(data)
    return [base + m.start() for m in re.finditer(rb'\xff\x15', code)
            if base + m.start() + 6 + struct.unpack_from('<i', code, m.start() + 2)[0] == slot]


def framer(fdes):
    _exact_fdes(fdes)
    _exact_tables()
    ordered = sorted(fdes, key=lambda f: f['start'])
    starts = [f['start'] for f in ordered]

    def frame(va):
        i = bisect.bisect_right(starts, va) - 1
        if i < 0 or not ordered[i]['start'] <= va < ordered[i]['end']:
            raise ValueError(f'{va:#x} has no FDE')
        return ordered[i]['start']
    return frame


def disp32_operands(data, disp):
    """[reg+disp32] ModRM operands (mod=10) whose base is not rsp; returns ModRM addresses (as #5952)."""
    _exact_data_mutable(data)
    _exact_int(disp, "disp", 1 << 128, -(1 << 128))
    _exact_tables()
    base, code = text(data)
    out = []
    for m in re.finditer(re.escape(struct.pack('<i', disp)), code):
        i = m.start()
        if i >= 1 and code[i - 1] >> 6 == 2 and code[i - 1] & 7 != 4:
            out.append(base + i - 1)
        elif i >= 2 and code[i - 2] >> 6 == 2 and code[i - 2] & 7 == 4 and code[i - 1] & 7 != 4:
            out.append(base + i - 2)
    return out

SHAPES = {
    'A': 'observer base: 0x2f19520 builds observer %r via the constructor slot and moves it to rbx+0x8 '
         'behind tag byte 0; [rbx+0x208]/[rbx+0x218] are 16-byte stores of observer +0x200..+0x21f in '
         'that move; then observer +0x1f8 = 6000 and rbx+0x268 = 1',
    'B': 'not an observer: rax comes from the lazy path (add rax, 0x110 / mov rax, [rax], or slot '
         '0x64e4e70), then rdx = [rax+0x208] is raised to at least (r13 == -1)',
    'C': 'not an observer: r14 = [rsp+0x18] also holds +0x9d8 or +0x1548; [r14+0x218] is compared with '
         '0x8000000000000000 (observer +0x218 is an f64)',
    'D': 'not an observer: the 0x2cc1120 state (byte +0xfb0, dwords +0xfb8/+0xfbc) keeps a begin/end '
         'pair of u32 items at +0x208/+0x210 and stores a pointer at +0x218',
    'E': 'not an observer: the 0x422abf0 field at +0x208..+0x227 is read whole and reset to (0, 8, 0, 0) '
         'in three places (observer +0x210 is an f64 sum)',
}


def bind(data, fdes):
    _exact_data_mutable(data)
    _exact_fdes(fdes)
    _exact_tables()
    for va, expect in FIXED.items():
        if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
            raise ValueError(f'instruction at {va:#x} changed')
    for va, prefix_len, length, target in RIP_REFS:
        raw = read_va(data, va, length)
        if va + length + struct.unpack_from('<i', raw, prefix_len)[0] != target:
            raise ValueError(f'reference at {va:#x} changed')
    if read_va(data, NAME[0], len(NAME[1])) != NAME[1]:
        raise ValueError('observer name changed')
    for modrm, (_, insn) in SITES.items():
        if not insn < modrm < insn + 8 or modrm not in range(insn, insn + len(FIXED[insn]) // 2):
            raise ValueError(f'site {modrm:#x} is not inside its pinned instruction')

    frame = framer(fdes)
    owners = {frame(v) for v in slot_calls(data, RECORD_SLOT) + slot_calls(data, CONSTRUCTOR_SLOT)}
    owners |= {RECORD, CONSTRUCTOR}
    census = {}
    for disp in (0x208, 0x218):
        census[disp] = [v for v in disp32_operands(data, disp) if frame(v) in owners]
    found = set(census[0x208]) | set(census[0x218])
    if found != NAMED_BY_5952 | set(SITES):
        raise ValueError('census changed: %s' % sorted(hex(v) for v in found ^ (NAMED_BY_5952 | set(SITES))))

    table = []
    for modrm in sorted(SITES):
        shape, insn = SITES[modrm]
        disp = 0x208 if modrm in census[0x208] else 0x218
        table.append([hex(modrm), hex(frame(modrm)), hex(disp), shape, hex(insn)])
    counts = {s: sum(1 for v in SITES.values() if v[0] == s) for s in sorted(SHAPES)}
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'census': {
            'owner_functions': len(owners),
            'plus_0x208': len(census[0x208]),
            'plus_0x218': len(census[0x218]),
            'named_by_5952': sorted(hex(v) for v in NAMED_BY_5952),
            'classified_here': len(SITES),
        },
        'shapes': {s: (SHAPES[s] % NAME[1].decode() if s == 'A' else SHAPES[s]) for s in sorted(SHAPES)},
        'shape_counts': counts,
        'sites': table,
        'observer_semantic_reads_outside_record': 0,
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    _exact_value(result, "result")
    _exact_tables()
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print('sites=%d shapes=%s' % (result['census']['classified_here'], result['shape_counts']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
