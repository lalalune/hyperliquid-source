#!/usr/bin/env python3
"""Bind where the node #115 observer's day totals go, and the first sampler's collect (20th stage).

Continues #5940, which found that observer +0x200 sums the count argument and
+0x208 counts record calls for the current UTC day (+0x240). This tool binds:

1. the day value sum +0x210: the record entry 0x1547530 converts the count
   argument (x50 when the flag +0x25c is 1) to f64, multiplies it by the
   value argument (mulsd at 0x15475fd), adds it to +0x210 (0x1547660) and
   stores the result at 0x1547758;
2. the window-record path: once the window holds at least 10 samples
   (0x1547f4b), it loads +0x210, rejects a non-finite sum, loads +0x200
   (0x1547f78), clamps a sum in (-1e-15, 0) to 0, skips the record when the
   day count is 0 or the sum is below -1e-15, divides the sum by the count
   converted to f64 (0x1547fdd) and rejects a non-finite quotient;
3. the count is stored at rsp+0x1c8 and the quotient at rsp+0x58, then
   copied to rsp+0x128 and rsp+0x130 (0x15487d8..0x15487ee). The record
   passed to the line writer is rsp+0xd8 (0x15489b0, #5854), so these are
   record +0x50 and +0x58, which the serializer 0x1548f40 writes as
   "total_n" (u64 helper) and "total_mean" (f64 helper);
4. +0x208 is read only by its own increment in this function;
5. the two other callers of the B-tree iterator 0x51360a0 are in 0x5b70cf0,
   a second collect of 8-byte pointers with the same two input modes as
   0x5b926e0. Its only direct callers are two sites in the first block-step
   sampler 0x5b298d0; each reads only the result's capacity and pointer and
   frees the buffer, as in #5940.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses; ends are exclusive.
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
PACKET = ROOT / 'research/work-items/RE-008-observer-day-totals-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

RECORD = (0x1547530, 0x1548ba3)
SERIALIZER = 0x1548f40
LINE_WRITE = 0x14c3370
BTREE_NEXT = 0x51360a0
COLLECT_A = 0x5b926e0
COLLECT_B = 0x5b70cf0
SAMPLER_A = 0x5b298d0
SAMPLER_B = 0x5b2a130
FREE_SLOT = 0x64df4a0
EPSILON = 0x458fa0
FIELDS = ((0x466de5, b'total_n', 0x50), (0x466dec, b'total_mean', 0x58))

FIXED = {
    # day reset on a new UTC date
    0x1547562: '39bb40020000',              # cmp [rbx+0x240], edi
    0x154756d: '0f118300020000',            # movups [rbx+0x200], xmm0   (+0x200, +0x208)
    0x1547574: '48c7831002000000000000',    # mov qword [rbx+0x210], 0
    # count x50 and value product
    0x15475b1: '80bb5c02000001',            # cmp byte [rbx+0x25c], 1
    0x15475ba: 'b932000000',                # mov ecx, 50
    0x15475fd: 'f20f59e3',                  # mulsd xmm4, xmm3          (count * value)
    0x1547658: 'f20f108310020000',          # movsd xmm0, [rbx+0x210]
    0x1547660: 'f20f58c4',                  # addsd xmm0, xmm4
    0x1547758: 'f20f118b10020000',          # movsd [rbx+0x210], xmm1
    # +0x200 saturating add, +0x208 saturating increment
    0x154770d: '488b8b00020000',            # mov rcx, [rbx+0x200]
    0x1547714: '4c01f1',                    # add rcx, r14
    0x1547721: '480f42f2',                  # cmovb rsi, rdx           (u64::MAX)
    0x1547729: '4889b300020000',            # mov [rbx+0x200], rsi
    0x1547730: '488b8b08020000',            # mov rcx, [rbx+0x208]
    0x1547737: '48ffc1',                    # inc rcx
    0x154773a: '480f44ca',                  # cmove rcx, rdx
    0x154773e: '48898b08020000',            # mov [rbx+0x208], rcx
    # window record: at least 10 samples
    0x1547f47: '4c8b6358',                  # mov r12, [rbx+0x58]
    0x1547f4b: '4983fc0a',                  # cmp r12, 10
    0x1547f4f: '0f8202070000',              # jb 0x1548657             (no record)
    0x1547f55: 'f30f7e8b10020000',          # movq xmm1, [rbx+0x210]
    0x1547f72: '0f8fdf060000',              # jg 0x1548657             (non-finite sum)
    0x1547f78: '488b9300020000',            # mov rdx, [rbx+0x200]
    0x1547f93: '660f57c9',                  # xorpd xmm1, xmm1         (tiny negative -> 0)
    0x1547f97: '4885d2',                    # test rdx, rdx
    0x1547fa4: '0f94c0',                    # sete al                  (count 0)
    0x1547fab: '0f97c1',                    # seta cl                  (sum < 0)
    0x1547fb0: '0f85a1060000',              # jne 0x1548657
    0x1547fb6: '66480f6ec2',                # movq xmm0, rdx           (u64 -> f64)
    0x1547fdd: 'f20f5eca',                  # divsd xmm1, xmm2         (sum / count)
    0x1547ff6: '0f8f5b060000',              # jg 0x1548657             (non-finite mean)
    0x1547ffc: '48899424c8010000',          # mov [rsp+0x1c8], rdx
    0x1548004: 'f20f114c2458',              # movsd [rsp+0x58], xmm1
    # copies into the record (rsp+0xd8 + 0x50 / + 0x58)
    0x15487d8: '488b8424c8010000',          # mov rax, [rsp+0x1c8]
    0x15487e0: '4889842428010000',          # mov [rsp+0x128], rax
    0x15487e8: 'f20f10442458',              # movsd xmm0, [rsp+0x58]
    0x15487ee: 'f20f11842430010000',        # movsd [rsp+0x130], xmm0
    0x15489b0: '488d9424d8000000',          # lea rdx, [rsp+0xd8]      (record)
    # serializer: record +0x50 / +0x58 with their names
    0x1548fa8: '488d4b50',                  # lea rcx, [rbx+0x50]
    0x1548fb8: 'ba07000000',                # mov edx, 7
    0x1548fd6: '488d4b58',                  # lea rcx, [rbx+0x58]
    0x1548fe6: 'ba0a000000',                # mov edx, 10
    # first sampler: collect result freed unread (two sites)
    0x5b29cad: '488d7c2408',                # lea rdi, [rsp+0x8]       (result)
    0x5b29cbf: '488b742408',                # mov rsi, [rsp+0x8]       (capacity)
    0x5b29cc9: '488b7c2410',                # mov rdi, [rsp+0x10]      (pointer)
    0x5b29cce: '48c1e603',                  # shl rsi, 3
    0x5b29df5: '488d7c2408',                # lea rdi, [rsp+0x8]
    0x5b29e07: '488b742408',                # mov rsi, [rsp+0x8]
    0x5b29e11: '488b7c2410',                # mov rdi, [rsp+0x10]
    0x5b29e16: '48c1e603',                  # shl rsi, 3
    # second collect: two input modes, B-tree iterator, 8-byte growth
    0x5b70d04: '833e02',                    # cmp dword [rsi], 2
    0x5b70d96: 'bb04000000',                # mov ebx, 4               (minimum capacity)
    0x5b70efc: 'b908000000',                # mov ecx, 8
    0x5b70f01: '41b808000000',              # mov r8d, 8
}
CALLS = {
    # (call site va): target
    0x15489bb: LINE_WRITE,
    0x1548fbd: 0x159b710,       # u64 helper   (total_n)
    0x1548feb: 0x159c0f0,       # f64 helper   (total_mean)
    0x5b29cba: COLLECT_B,
    0x5b29cd4: FREE_SLOT,
    0x5b29e02: COLLECT_B,
    0x5b29e1c: FREE_SLOT,
    0x5b70d4c: BTREE_NEXT,
    0x5b70eb3: BTREE_NEXT,
    0x5b70f0d: 0x5963a10,       # grow
}
LEAS = {
    # (lea va): target
    0x1547f89: EPSILON,         # ucomisd xmm1, [rip -> -1e-15] (prefix 660f2e0d)
    0x1548fac: FIELDS[0][0],
    0x1548fda: FIELDS[1][0],
}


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
    _exact_int(BTREE_NEXT, "btree next", 1 << 64, -(1 << 63))
    _exact_dict(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_int(COLLECT_A, "collect a", 1 << 64, -(1 << 63))
    _exact_int(COLLECT_B, "collect b", 1 << 64, -(1 << 63))
    _exact_int(EPSILON, "epsilon", 1 << 64, -(1 << 63))
    _exact_tuple(FIELDS, "fields")
    _exact_pinned(FIELDS, "fields")
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(FREE_SLOT, "free slot", 1 << 64, -(1 << 63))
    _exact_dict(LEAS, "leas")
    _exact_pinned(LEAS, "leas")
    _exact_int(LINE_WRITE, "line write", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_tuple(RECORD, "record")
    _exact_pinned(RECORD, "record")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_int(SAMPLER_A, "sampler a", 1 << 64, -(1 << 63))
    _exact_int(SAMPLER_B, "sampler b", 1 << 64, -(1 << 63))
    _exact_int(SERIALIZER, "serializer", 1 << 64, -(1 << 63))
    _exact_str(SHA256, "sha256")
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


def fixed(data, va, expect):
    _exact_data_mutable(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_hex_text(expect, "expect")
    _exact_tables()
    if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
        raise ValueError(f'instruction at {va:#x} changed')


def call_target(data, va):
    _exact_data_mutable(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    raw = read_va(data, va, 6)
    if raw[0] == 0xe8:
        return va + 5 + struct.unpack_from('<i', raw, 1)[0]
    if raw[:2] == b'\xff\x15':
        return va + 6 + struct.unpack_from('<i', raw, 2)[0]
    raise ValueError(f'instruction at {va:#x} changed')


def rip_target(data, va):
    _exact_data_mutable(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    raw = read_va(data, va, 8)
    if raw[:3] == b'\x48\x8d\x35':
        return va + 7 + struct.unpack_from('<i', raw, 3)[0]
    if raw[:4] == b'\x66\x0f\x2e\x0d':
        return va + 8 + struct.unpack_from('<i', raw, 4)[0]
    raise ValueError(f'instruction at {va:#x} changed')


def frame_of(fdes, va):
    _exact_fdes(fdes)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_tables()
    ordered = sorted(fdes, key=lambda f: f['start'])
    starts = [f['start'] for f in ordered]
    i = bisect.bisect_right(starts, va) - 1
    if i < 0 or not ordered[i]['start'] <= va < ordered[i]['end']:
        raise ValueError(f'{va:#x} has no FDE')
    return ordered[i]['start'], ordered[i]['end']


def direct_calls(data, target):
    _exact_data_mutable(data)
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    _exact_tables()
    sec = next(s for s in sections(data) if s['name'] == '.text')
    base, code = sec['address'], data[sec['offset']:sec['offset'] + sec['size']]
    return [base + m.start() for m in re.finditer(rb'\xe8', code)
            if m.start() + 5 <= len(code)
            and base + m.start() + 5 + struct.unpack_from('<i', code, m.start() + 1)[0] == target]


def field_refs(data, lo, hi, disp):
    """Instructions in [lo, hi) with a [rbx+disp32] memory operand (ModRM mod=10, rm=rbx)."""
    _exact_data_mutable(data)
    _exact_int(lo, "lo", 1 << 128, -(1 << 128))
    _exact_int(hi, "hi", 1 << 128, -(1 << 128))
    _exact_int(disp, "disp", 1 << 128, -(1 << 128))
    _exact_tables()
    code = read_va(data, lo, hi - lo)
    pattern = re.compile(rb'[\x83\x8b\x93\x9b\xa3\xab\xb3\xbb]' + re.escape(struct.pack('<i', disp)))
    return [lo + m.start() for m in pattern.finditer(code)]


def bind(data, fdes):
    _exact_data_mutable(data)
    _exact_fdes(fdes)
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, target in CALLS.items():
        if call_target(data, va) != target:
            raise ValueError(f'call at {va:#x} changed')
    for va, target in LEAS.items():
        if rip_target(data, va) != target:
            raise ValueError(f'reference at {va:#x} changed')
    for va, name, _ in FIELDS:
        if read_va(data, va, len(name)) != name:
            raise ValueError('field name changed')
    epsilon = struct.unpack('<d', read_va(data, EPSILON, 8))[0]
    if epsilon != -1e-15:
        raise ValueError('epsilon changed')

    refs = {hex(d): [hex(v) for v in field_refs(data, *RECORD, d)] for d in (0x200, 0x208, 0x210, 0x218)}
    collect_b_callers = direct_calls(data, COLLECT_B)
    btree_callers = direct_calls(data, BTREE_NEXT)
    collect_a_callers = direct_calls(data, COLLECT_A)
    if {frame_of(fdes, v)[0] for v in collect_b_callers} != {SAMPLER_A}:
        raise ValueError('collect caller census changed')
    if {frame_of(fdes, v)[0] for v in btree_callers} != {COLLECT_A, COLLECT_B}:
        raise ValueError('iterator caller census changed')

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'day_fields': {
            'reset': '0x1547562 date compare; 0x154756d zero +0x200,+0x208; 0x1547574 zero +0x210',
            '+0x200': 'saturating sum of the count argument (x50 when +0x25c == 1): 0x154770d..0x1547729',
            '+0x208': 'saturating record-call count: 0x1547730..0x154773e; no other read in the record entry',
            '+0x210': 'f64 sum: load 0x1547658, add count*value (mulsd 0x15475fd, addsd 0x1547660), '
                      'store 0x1547758 (the branchy range check between them is not mapped)',
            '+0x218': 'no [rbx+0x218] operand in the record entry',
            'record_entry_rbx_disp32_modrm_sites': refs,
        },
        'window_record': {
            'gate': '0x1547f4b window samples (+0x58) >= 10, else no record',
            'sum': '0x1547f55 load +0x210; 0x1547f72 skip when not finite',
            'count': '0x1547f78 load +0x200',
            'clamp': 'sum in (%r, 0) -> 0 (0x1547f93); count 0 or sum < 0 after that -> no record (0x1547fb0)'
                     % epsilon,
            'mean': '0x1547fdd sum / (f64)count; 0x1547ff6 skip when not finite',
            'to_record': {'count': '0x1547ffc rsp+0x1c8 -> 0x15487e0 rsp+0x128 = record +0x50',
                          'mean': '0x1548004 rsp+0x58 -> 0x15487ee rsp+0x130 = record +0x58',
                          'record': '0x15489b0 lea rdx, [rsp+0xd8]; 0x15489bb call %s' % hex(LINE_WRITE)},
        },
        'json_fields': {name.decode(): {'record_offset': hex(off), 'name_at': hex(va)}
                        for va, name, off in FIELDS},
        'first_sampler_collect': {
            'collect': hex(COLLECT_B),
            'callers': [hex(v) for v in collect_b_callers],
            'caller_function': hex(SAMPLER_A),
            'result': 'only capacity [rsp+0x8] and pointer [rsp+0x10] read, then freed (0x5b29cd4, 0x5b29e1c)',
            'input_modes': 'tag 2 at [rsi]: two runs of 0x20-byte elements; else B-tree iterator %s'
                           % hex(BTREE_NEXT),
            'capacity': 'max(4, hint + 1); grow 0x5963a10 with element size 8, align 8',
        },
        'iterator_callers': [hex(v) for v in btree_callers],
        'second_sampler_collect_callers': [hex(v) for v in collect_a_callers],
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
    print('total_n=+0x50 total_mean=+0x58 collect_b_callers=%d' % len(result['first_sampler_collect']['callers']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
