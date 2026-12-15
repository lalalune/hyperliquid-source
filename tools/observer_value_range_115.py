#!/usr/bin/env python3
"""Bind the node #115 observer's per-record value clamps and day/window sums (21st stage).

Continues #5946, which found that the record entry 0x1547530 adds count*value
to the day sum +0x210. This tool binds the code between the product
(mulsd at 0x15475fd) and the window sum store (0x1547898):

1. the count: when the flag +0x25c is 1 the count is multiplied by 50
   (mul at 0x15475c2); on overflow (jo) it becomes u64::MAX (0x1548a0b);
2. the product clamp: the product's bits are classified with the masks
   0x7fffffffffffffff, 0xfff0000000000000 and 0xfffffffffffff and the bound
   0x3ff; the product is kept when it is +-0 or positive finite, otherwise
   (negative, NaN, +-inf) it is replaced by 0.0;
3. the day sums: +0x210 = clamp(+0x210 + product), +0x200 = count added
   with u64 saturation, +0x208 = calls + 1 with u64 saturation; the sum
   clamp keeps +-0 and positive finite values, maps +inf to the constant at
   0x459090 (2^64 as f64), and maps anything else to 0.0;
4. the window: the raw value is pushed to the front of the ring at
   +0x40 (cap), +0x48 (buffer), +0x50 (head), +0x58 (len); the length is cut
   to the limit at +0x1f8; +0x88 = clamp(+0x88 + product), +0x78 = count
   added with u64 saturation, +0x80 = calls + 1 with u64 saturation;
5. the day reset (+0x240 differs from the record date) zeroes +0x200..+0x218
   and the ring head and length;
6. a census of disp32 [reg+0x208] and [reg+0x218] operands (not rsp-based)
   inside the 77 functions that call the record or constructor slot.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses; ends are exclusive.
"""
import argparse
import bisect
import json
import math
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-observer-value-range-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

RECORD = 0x1547530
CONSTRUCTOR = 0x1548bb0
RECORD_SLOT = 0x64e1010
CONSTRUCTOR_SLOT = 0x64e1020
SATURATED = 0x459090
TWO_POW_64 = 0x43f0000000000000

FIXED = {
    # day reset
    0x1547562: '39bb40020000',            # cmp [rbx+0x240], edi        (record date)
    0x1547568: '7447',                    # je 0x15475b1                (same day)
    0x154756d: '0f118300020000',          # movups [rbx+0x200], 0       (+0x200, +0x208)
    0x1547574: '48c7831002000000000000',  # mov qword [rbx+0x210], 0
    0x1547586: '48c7435800000000',        # mov qword [rbx+0x58], 0     (ring len)
    0x154758e: '48c7435000000000',        # mov qword [rbx+0x50], 0     (ring head)
    # count x50, saturating
    0x15475b1: '80bb5c02000001',          # cmp byte [rbx+0x25c], 1
    0x15475ba: 'b932000000',              # mov ecx, 50
    0x15475c2: '48f7e1',                  # mul rcx
    0x15475cb: '0f803a140000',            # jo 0x1548a0b
    0x1548a0b: '49c7c6ffffffff',          # mov r14, -1                 (u64::MAX)
    0x1548a12: 'e9c5ebffff',              # jmp 0x15475dc
    0x15475fd: 'f20f59e3',                # mulsd xmm4, xmm3            (count * value)
    # product classification
    0x1547606: '49b8ffffffffffffff7f',    # movabs r8, 0x7fffffffffffffff
    0x1547616: '49bf000000000000f0ff',    # movabs r15, 0xfff0000000000000
    0x1547620: '4a8d1438',                # lea rdx, [rax+r15]
    0x1547624: '48c1ea35',                # shr rdx, 53
    0x154762c: '4885c9',                  # test rcx, rcx               (sign)
    0x154762f: '7974',                    # jns 0x15476a5
    0x1547634: '81faff030000',            # cmp edx, 0x3ff              (normal)
    0x154763c: '49bdffffffffffff0f00',    # movabs r13, 0xfffffffffffff
    0x154764a: '4c39e9',                  # cmp rcx, r13                (subnormal)
    0x154764f: '4885c0',                  # test rax, rax               (zero)
    0x1547652: '7404',                    # je 0x1547658                (keep +-0)
    0x1547654: '660f28e1',                # movapd xmm4, xmm1
    0x15476cb: '660f28c8',                # movapd xmm1, xmm0           (0.0 or kept)
    # day value sum
    0x1547658: 'f20f108310020000',        # movsd xmm0, [rbx+0x210]
    0x1547660: 'f20f58c4',                # addsd xmm0, xmm4
    0x1547705: 'f20f100d8319f1fe',        # movsd xmm1, [0x459090]      (2^64)
    0x1547745: '48b9000000000000f07f',    # movabs rcx, 0x7ff0000000000000
    0x154774f: '4839c8',                  # cmp rax, rcx                (+-inf)
    0x1547752: '7404',                    # je 0x1547758                (keep 2^64 or 0)
    0x1547754: '660f28c8',                # movapd xmm1, xmm0
    0x1547758: 'f20f118b10020000',        # movsd [rbx+0x210], xmm1
    # day count and calls, saturating
    0x154770d: '488b8b00020000',          # mov rcx, [rbx+0x200]
    0x1547714: '4c01f1',                  # add rcx, r14
    0x1547721: '480f42f2',                # cmovb rsi, rdx              (carry -> u64::MAX)
    0x1547729: '4889b300020000',          # mov [rbx+0x200], rsi
    0x1547730: '488b8b08020000',          # mov rcx, [rbx+0x208]
    0x1547737: '48ffc1',                  # inc rcx
    0x154773a: '480f44ca',                # cmove rcx, rdx              (wrap -> u64::MAX)
    0x154773e: '48898b08020000',          # mov [rbx+0x208], rcx
    # window ring push and sums
    0x15477b7: '48894350',                # mov [rbx+0x50], rax         (head)
    0x15477be: '48894b58',                # mov [rbx+0x58], rcx         (len + 1)
    0x15477c2: 'f20f111cc2',              # movsd [rdx+rax*8], xmm3     (raw value)
    0x15477c7: '4c396358',                # cmp [rbx+0x58], r12         (limit +0x1f8)
    0x15477cd: '4c896358',                # mov [rbx+0x58], r12
    0x15477d1: 'f20f58a388000000',        # addsd xmm4, [rbx+0x88]
    0x154784a: 'f20f10053e18f1fe',        # movsd xmm0, [0x459090]
    0x1547852: '4c037378',                # add r14, [rbx+0x78]
    0x1547860: '480f42d1',                # cmovb rdx, rcx
    0x1547868: '48895378',                # mov [rbx+0x78], rdx
    0x1547870: '488b9380000000',          # mov rdx, [rbx+0x80]
    0x1547877: '48ffc2',                  # inc rdx
    0x154787a: '480f44d1',                # cmove rdx, rcx
    0x154787e: '48899380000000',          # mov [rbx+0x80], rdx
    0x1547885: '48b9000000000000f07f',    # movabs rcx, 0x7ff0000000000000
    0x1547898: 'f20f118388000000',        # movsd [rbx+0x88], xmm0
    # constructor: +0x218 is the scaled first guard constant (#5865)
    0x1548dd2: 'f2410f118618020000',      # movsd [r14+0x218], xmm0
    # census spot checks
    0x15ed69c: '488dbb08020000',          # lea rdi, [rbx+0x208]
    0x15ed6a3: '80bb0002000000',          # cmp byte [rbx+0x200], 0
    0x422acd0: '488bb808020000',          # mov rdi, [rax+0x208]
    0x422acde: '488b9018020000',          # mov rdx, [rax+0x218]
    0x422acec: '48c7800802000000000000',  # mov qword [rax+0x208], 0
    0x422acf7: '48c7801002000008000000',  # mov qword [rax+0x210], 8
}
RIP_REFS = ((0x1547705, 4, 8, SATURATED), (0x154784a, 4, 8, SATURATED))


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
    _exact_path(PACKET, "packet")
    _exact_int(RECORD, "record", 1 << 64, -(1 << 63))
    _exact_int(RECORD_SLOT, "record slot", 1 << 64, -(1 << 63))
    _exact_str(RELATIVE, "relative")
    _exact_tuple(RIP_REFS, "rip refs")
    _exact_pinned(RIP_REFS, "rip refs")
    _exact_path(ROOT, "root")
    _exact_int(SATURATED, "saturated", 1 << 64, -(1 << 63))
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_int(TWO_POW_64, "two pow 64", 1 << 64, -(1 << 63))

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
    """[reg+disp32] ModRM operands (mod=10) whose base is not rsp; returns ModRM addresses."""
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


def bits(x):
    _exact_float(x, "x")
    _exact_tables()
    return struct.unpack('<Q', struct.pack('<d', x))[0]


def keep_product(x):
    """Product clamp traced from 0x1547601..0x1547658: keep +-0 and positive finite, else 0.0."""
    _exact_float(x, "x")
    _exact_tables()
    b = bits(x)
    if b & 0x7fffffffffffffff == 0:
        return x
    return x if b >> 63 == 0 and math.isfinite(x) else 0.0


def clamp_sum(x):
    """Sum clamp traced from 0x1547664..0x1547758: +inf -> 2^64, negative/NaN/-inf -> 0.0."""
    _exact_float(x, "x")
    _exact_tables()
    if x == math.inf:
        return struct.unpack('<d', struct.pack('<Q', TWO_POW_64))[0]
    return keep_product(x)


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
    if struct.unpack('<Q', read_va(data, SATURATED, 8))[0] != TWO_POW_64:
        raise ValueError('saturation constant changed')

    frame = framer(fdes)
    record_calls = slot_calls(data, RECORD_SLOT)
    ctor_calls = slot_calls(data, CONSTRUCTOR_SLOT)
    owners = {frame(v) for v in record_calls + ctor_calls} | {RECORD, CONSTRUCTOR}
    census = {}
    for disp in (0x208, 0x218):
        sites = disp32_operands(data, disp)
        census[hex(disp)] = {
            'text_wide_non_rsp': len(sites),
            'in_owner_functions': [[hex(v), hex(frame(v))] for v in sites if frame(v) in owners],
        }

    two64 = struct.unpack('<d', struct.pack('<Q', TWO_POW_64))[0]
    samples = {'1.5': 1.5, '0.0': 0.0, '-0.0': -0.0, '5e-324': 5e-324, '1e308': 1e308,
               '-2.0': -2.0, '-5e-324': -5e-324, 'inf': math.inf, '-inf': -math.inf, 'nan': math.nan}
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'count': {
            'x50': hex(0x15475b1) + ' flag +0x25c == 1 -> mul by 50 at ' + hex(0x15475c2),
            'overflow': hex(0x15475cb) + ' jo -> ' + hex(0x1548a0b) + ' count = u64::MAX',
        },
        'product_clamp': {
            'span': [hex(0x1547601), hex(0x1547658)],
            'masks': ['0x7fffffffffffffff', '0xfff0000000000000', '0xfffffffffffff', 'normal bound 0x3ff'],
            'rule': 'keep +-0 and positive finite; negative, NaN and +-inf become 0.0',
            'samples': {k: repr(keep_product(v)) for k, v in samples.items()},
        },
        'sum_clamp': {
            'saturation_constant': '%s = %s (%r)' % (hex(SATURATED), hex(TWO_POW_64), two64),
            'rule': 'keep +-0 and positive finite; +inf becomes 2^64; negative, NaN and -inf become 0.0',
            'samples': {k: repr(clamp_sum(v)) for k, v in samples.items()},
        },
        'day': {
            'reset': hex(0x1547562) + ' date +0x240 differs -> +0x200..+0x218 = 0, ring +0x50/+0x58 = 0',
            '+0x200': 'count, u64 saturating add (' + hex(0x1547721) + ')',
            '+0x208': 'calls + 1, u64 saturating (' + hex(0x154773a) + ')',
            '+0x210': 'clamp_sum(+0x210 + product) (' + hex(0x1547758) + ')',
        },
        'window': {
            'ring': '+0x40 cap, +0x48 buffer, +0x50 head, +0x58 len; raw value pushed at '
                    + hex(0x15477c2) + '; len cut to +0x1f8 at ' + hex(0x15477cd),
            '+0x78': 'count, u64 saturating add (' + hex(0x1547860) + ')',
            '+0x80': 'calls + 1, u64 saturating (' + hex(0x154787a) + ')',
            '+0x88': 'clamp_sum(+0x88 + product) (' + hex(0x1547898) + ')',
        },
        'plus_0x218_store': hex(0x1548dd2) + ' constructor movsd [r14+0x218] (scaled first guard constant, #5865)',
        'census': {
            'owner_functions': len(owners),
            'record_slot_calls': len(record_calls),
            'constructor_slot_calls': len(ctor_calls),
            'operands': census,
            'spot_checks': {
                hex(0x15ed69c): 'byte flag at +0x200 and a pointer at +0x208: not the observer layout',
                hex(0x422acd0): '+0x208..+0x220 read, then +0x208 = 0 and +0x210 = 8: not the observer layout',
            },
        },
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
    c = result['census']['operands']
    print(f"owners={result['census']['owner_functions']} "
          f"plus208={len(c['0x208']['in_owner_functions'])} plus218={len(c['0x218']['in_owner_functions'])}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
