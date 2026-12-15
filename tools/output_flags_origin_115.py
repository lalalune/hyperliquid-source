#!/usr/bin/env python3
"""Bind where node #115's output-flag struct comes from and what setter byte +0x18 does (13th stage).

Continues #5883 (the flag reader 0x564d390) and #5892 (the two pollers build
the setter 0x51cf360 argument with +0x18 = 0 and the flags shifted by one).
This tool binds:

1. the subcommand matcher: after matching `run-non-validator` the reader
   (slot 0x64ebcb8 -> 0x564d390) writes its struct to enum +0x8 and the tag
   is 2; after matching `run-validator` the same reader writes enum +0x8 and
   the tag is 3;
2. the parent future 0x2ae41e0: it copies its +0x10..+0x50 to +0xc0..+0x100,
   switches on the qword at +0xc0 (tag 2 -> table case 0, tag 3 -> case 1),
   and in both cases copies +0xc8..+0xf0 (0x28 bytes) to the poller future
   +0x0..+0x28 at +0x220, stores a mode byte (2 or 1) at future +0x28, and
   calls the poller 0x2aeaef0;
3. setter byte +0x18: copied to [rsp+0x13] at 0x51cf387 and tested only at
   0x51d0856; when set, two 0x38-byte values are built (empty Vec, f64 15.0)
   and copied to output +0xae0 and +0xb18; when clear both get the tag rbp+1.
   #5892 shows both setter callers pass 0, so the set branch is not taken on
   those paths.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses; ends are exclusive.
"""
import argparse
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-output-flags-origin-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

READER, READER_SLOT = 0x564d390, 0x64ebcb8
SETTER, SETTER_SLOT = 0x51cf360, 0x64e7428
PARENT, POLLER = 0x2ae41e0, 0x2aeaef0
JUMP_TABLE = 0x60411c
NON_VALIDATOR = (0x454460, b'run-non-validato', 0x453cb0, b'r')
FIFTEEN = 0x402e000000000000

FIXED = {
    # matcher: run-non-validator -> reader -> tag 2
    0x56550a2: 'f30f6f00',                  # movdqu xmm0, [rax]
    0x56550a6: '0fb64010',                  # movzx eax, byte [rax+0x10]
    0x56550c6: '3dffff0000',                # cmp eax, 0xffff
    0x56550da: '488d7b08',                  # lea rdi, [rbx+8]
    0x56550e4: '48c70302000000',            # mov qword [rbx], 2
    # matcher: run-validator -> reader -> tag 3
    0x5654e03: '48b972756e2d76616c69',      # movabs rcx, 'run-vali'
    0x5654e0d: '483308',                    # xor rcx, [rax]
    0x5654e10: '48ba616c696461746f72',      # movabs rdx, 'alidator'
    0x5654e1a: '48335005',                  # xor rdx, [rax+5]
    0x56551e5: '488d7b08',                  # lea rdi, [rbx+8]
    0x56551ef: '48c70303000000',            # mov qword [rbx], 3
    # parent: +0x10..+0x50 -> +0xc0..+0x100
    0x2ae4548: '0f104310',                  # movups xmm0, [rbx+0x10]
    0x2ae454c: '0f104b20',
    0x2ae4550: '0f105330',
    0x2ae4554: '0f105b40',
    0x2ae4558: '0f119bf0000000',            # -> +0xf0
    0x2ae455f: '0f1193e0000000',            # -> +0xe0
    0x2ae4566: '0f118bd0000000',            # -> +0xd0
    0x2ae456d: '0f1183c0000000',            # -> +0xc0
    # parent: switch on +0xc0 (tag - 2, else case 12)
    0x2ae4586: '488d83c0000000',            # lea rax, [rbx+0xc0]
    0x2ae458d: '488b00',                    # mov rax, [rax]
    0x2ae4593: '4883e902',                  # sub rcx, 2
    0x2ae4597: 'ba0c000000',                # mov edx, 12
    0x2ae459c: '480f43d1',                  # cmovae rdx, rcx
    0x2ae45ae: '48631491',                  # movsxd rdx, [rcx+rdx*4]
    0x2ae45b5: 'ffe2',                      # jmp rdx
    # case 0 (tag 2): payload +0xc8..+0xf0 -> future +0x220.., mode 2, call poller
    0x2ae45da: '0f1083c8000000',
    0x2ae45e1: '0f118320020000',
    0x2ae45e8: '0f1083d8000000',
    0x2ae45ef: '0f118330020000',
    0x2ae45f6: '488b8be8000000',
    0x2ae45fd: '48898b40020000',
    0x2ae4604: 'c6834802000002',            # mov byte [rbx+0x248], 2
    0x2ae461d: '4c8db320020000',            # lea r14, [rbx+0x220]
    0x2ae4624: '4c89f7',                    # mov rdi, r14
    # case 1 (tag 3): same copy, mode 1
    0x2ae543f: '0f1083c8000000',
    0x2ae5446: '0f118320020000',
    0x2ae544d: '0f1083d8000000',
    0x2ae5454: '0f118330020000',
    0x2ae545b: '488b8be8000000',
    0x2ae5462: '48898b40020000',
    0x2ae5469: 'c6834802000001',            # mov byte [rbx+0x248], 1
    0x2ae5482: '4c8db320020000',
    0x2ae5489: '4c89f7',
    # setter byte +0x18
    0x51cf383: '0fb64618',                  # movzx eax, byte [rsi+0x18]
    0x51cf387: '88442413',                  # mov [rsp+0x13], al
    0x51d0856: '807c241300',                # cmp byte [rsp+0x13], 0
    0x51d085b: '745f',                      # je 0x51d08bc
    0x51d085d: '48c784242002000008000000',  # mov qword [rsp+0x220], 8
    0x51d0874: '48b8000000000000' + '2e40',  # movabs rax, 15.0
    0x51d087e: '4889842438020000',          # mov [rsp+0x238], rax
    0x51d0891: '48c784245802000008000000',  # mov qword [rsp+0x258], 8
    0x51d08a5: '4889842470020000',          # mov [rsp+0x270], rax
    0x51d08b8: '31c0',                      # xor eax, eax  (set: tag 0)
    0x51d08bc: '488d4501',                  # lea rax, [rbp+1] (clear)
    0x51d08c5: '4889842418020000',          # mov [rsp+0x218], rax
    0x51d08cd: '4889842450020000',          # mov [rsp+0x250], rax
    0x51d09e3: '0f10842418020000',          # movups xmm0, [rsp+0x218]
    0x51d09eb: '410f1187e00a0000',          # movups [r15+0xae0], xmm0
    0x51d0a31: '0f10842450020000',          # movups xmm0, [rsp+0x250]
    0x51d0a59: '410f1187180b0000',          # movups [r15+0xb18], xmm0
}
CALLS = (
    # (va, prefix, length, target)
    (0x56550de, b'\xff\x15', 6, READER_SLOT),
    (0x56551e9, b'\xff\x15', 6, READER_SLOT),
    (0x56550ae, b'\x66\x0f\x74\x05', 8, NON_VALIDATOR[0]),
    (0x56550b6, b'\x66\x0f\x74\x0d', 8, NON_VALIDATOR[2]),
    (0x5654e21, b'\x0f\x84', 6, 0x56551d8),
    (0x56551d8, b'\x48\x8b\x76\x10', 0, None),
    (0x2ae45a7, b'\x48\x8d\x0d', 7, JUMP_TABLE),
    (0x2ae4627, b'\xe8', 5, POLLER),
    (0x2ae548c, b'\xe8', 5, POLLER),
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
    _exact_tuple(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_int(FIFTEEN, "fifteen", 1 << 64, -(1 << 63))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(JUMP_TABLE, "jump table", 1 << 64, -(1 << 63))
    _exact_tuple(NON_VALIDATOR, "non validator")
    _exact_pinned(NON_VALIDATOR, "non validator")
    _exact_path(PACKET, "packet")
    _exact_int(PARENT, "parent", 1 << 64, -(1 << 63))
    _exact_int(POLLER, "poller", 1 << 64, -(1 << 63))
    _exact_int(READER, "reader", 1 << 64, -(1 << 63))
    _exact_int(READER_SLOT, "reader slot", 1 << 64, -(1 << 63))
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_int(SETTER, "setter", 1 << 64, -(1 << 63))
    _exact_int(SETTER_SLOT, "setter slot", 1 << 64, -(1 << 63))
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")

def read_va(data, va, size):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    matches = [s for s in sections(data)
               if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = matches[0]['offset'] + va - matches[0]['address']
    return data[off:off + size]


def fixed(data, va, expect):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_hex_text(expect, "expect")
    if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
        raise ValueError(f'instruction at {va:#x} changed')


def target(data, va, prefix, length):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_bytes(prefix, "prefix")
    _exact_int(length, "length", 1 << 128, -(1 << 128))
    raw = read_va(data, va, max(length, len(prefix)))
    if raw[:len(prefix)] != prefix:
        raise ValueError(f'instruction at {va:#x} changed')
    if not length:
        return None
    return va + length + struct.unpack_from('<i', raw, len(prefix))[0]


def relative(data, slot):
    _exact_data(data)
    _exact_int(slot, "slot", 1 << 128, -(1 << 128))
    for sec in sections(data):
        if sec['type'] != 4:
            continue
        for va, info, addend in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
            if va == slot and info & 0xffffffff == 8:
                return addend
    raise ValueError(f'no relative relocation at {slot:#x}')


def jump_case(data, index):
    _exact_data(data)
    _exact_int(index, "index", 1 << 128, -(1 << 128))
    return JUMP_TABLE + struct.unpack('<i', read_va(data, JUMP_TABLE + 4 * index, 4))[0]


def frame(fdes, va):
    _exact_fdes(fdes)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    hits = [f for f in fdes if f['start'] <= va < f['end']]
    if len(hits) != 1:
        raise ValueError(f'{va:#x} is not in exactly one FDE')
    return hits[0]['start'], hits[0]['end']


def rsp13_accesses(data, lo, hi):
    """Byte census: ModRM/SIB [rsp+0x13] with disp8 inside the setter FDE."""
    _exact_data(data)
    _exact_int(lo, "lo", 1 << 128, -(1 << 128))
    _exact_int(hi, "hi", 1 << 128, -(1 << 128))
    code = read_va(data, lo, hi - lo)
    return [lo + m.start() for m in re.finditer(rb'[\x44\x4c\x54\x5c\x64\x6c\x74\x7c]\x24\x13', code)]


def bind(data, fdes):
    _exact_data(data)
    _exact_fdes(fdes)
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, want in CALLS:
        if target(data, va, prefix, length) != want:
            raise ValueError(f'reference at {va:#x} changed')
    if relative(data, READER_SLOT) != READER or relative(data, SETTER_SLOT) != SETTER:
        raise ValueError('slot relocation changed')
    if read_va(data, NON_VALIDATOR[0], 16) != NON_VALIDATOR[1] or read_va(data, NON_VALIDATOR[2], 1) != NON_VALIDATOR[3]:
        raise ValueError('subcommand name changed')
    words = (read_va(data, 0x5654e05, 8) + read_va(data, 0x5654e12, 8)[3:]).decode()
    if words != 'run-validator':
        raise ValueError('run-validator constant changed')
    cases = {2: jump_case(data, 0), 3: jump_case(data, 1)}
    if cases != {2: 0x2ae45b7, 3: 0x2ae5421}:
        raise ValueError('parent dispatch changed')
    for case, first in ((0x2ae45b7, 0x2ae45da), (0x2ae5421, 0x2ae543f)):
        if frame(fdes, case) != frame(fdes, first) or frame(fdes, case)[0] != PARENT:
            raise ValueError('case outside the parent future')
    if struct.unpack('<Q', read_va(data, 0x51d0876, 8))[0] != FIFTEEN:
        raise ValueError('constant changed')
    setter = frame(fdes, SETTER)
    accesses = rsp13_accesses(data, *setter)
    if accesses != [0x51cf388, 0x51d0857]:  # ModRM byte of 0x51cf387 and 0x51d0856
        raise ValueError('setter byte +0x18 access census changed')

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'subcommands': {
            'run-non-validator': 'match at %s (16 bytes %s + %s); reader slot %s -> %s writes enum +0x8; tag 2 at %s'
                                 % (hex(0x56550a2), hex(NON_VALIDATOR[0]), hex(NON_VALIDATOR[2]), hex(READER_SLOT),
                                    hex(READER), hex(0x56550e4)),
            'run-validator': 'match at %s (%r at +0, +5); reader writes enum +0x8; tag 3 at %s'
                             % (hex(0x5654e03), words, hex(0x56551ef)),
        },
        'parent_future': {
            'fn': hex(PARENT),
            'copy': '+0x10..+0x50 -> +0xc0..+0x100 (%s)' % hex(0x2ae4548),
            'switch': 'qword +0xc0 minus 2 indexes table %s, else case 12' % hex(JUMP_TABLE),
            'cases': {str(k): hex(v) for k, v in cases.items()},
            'poller_argument': 'both cases copy +0xc8..+0xf0 (0x28 bytes) to future +0x220..+0x248 '
                               'and call %s with rdi = +0x220' % hex(POLLER),
            'mode_byte_future_plus_0x28': {'tag 2': 2, 'tag 3': 1},
        },
        'setter_plus_0x18': {
            'copy': hex(0x51cf387) + ' mov [rsp+0x13], al',
            'test': hex(0x51d0856) + ' cmp byte [rsp+0x13], 0',
            'rsp13_accesses_in_setter_fde': [hex(v) for v in accesses],
            'set': 'two 0x38-byte values: qword 0 (tag), 8 (dangling ptr), 0, 0, f64 15.0, dword 0',
            'clear': 'both tags = rbp + 1 (%s)' % hex(0x51d08bc),
            'stored': ['output +0xae0 (%s)' % hex(0x51d09eb), 'output +0xb18 (%s)' % hex(0x51d0a59)],
        },
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    _exact_result(result, "result")
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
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
    print('cases=%s' % result['parent_future']['cases'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
