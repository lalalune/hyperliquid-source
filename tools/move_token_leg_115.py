#!/usr/bin/env python3
"""Bind the node #115 move_token leg 0x54df920 and the 0x55817e0 early exit (stage 100).

Continues #6210 (stage 98) and #6212 (stage 99). Stage 99 found that
0x5580d10 calls 0x54df920 with r8d = 1 (failure formats 'move_token
to_spot: ') and then with r8d = 0 (failure formats 'move_token from_spot: '),
unless its r8 equals the first stack argument and r8 is 0 or r9 equals the
second. This tool binds:

1. the 0x54df920 arguments: rsi = box, rdx = clearinghouse index (checked
   against Locus cls length box +0x7d0; out of range -> the
   clearinghouses.rs:11:29 unwrap panic, error tag 0x156), rcx = a 20-byte key,
   r8 = leg (0, 1 or 2), r9 = amount (signed; negative -> the
   qtys/mod.rs:847:1 Result::unwrap panic);
2. the element is box +0x7c8 + index * 0x510; the leg reads its +0x58 word
   and looks the key up in Locus vlt (box +0xa18), testing the entry byte
   +0xb7;
3. amount * 100 overflow -> tag 0x106; amount <= 0 -> tag 0x1a2 with no move;
4. leg 1: a balance read (slot 0x64e5078 -> 0x446bdd0) below the amount ->
   tag 0x34; otherwise slot 0x64e7170 (0x447db40) and element +0x4a8 -=
   amount (signed overflow saturates and is recorded with the
   impl_ntl.rs:70:1 Location through the registry slot 0x64e4ea8);
5. leg 0: a check through slot 0x64e5af8 (0x3bf4b00) on Locus scl (box +0x80)
   must pass, then 0x3bfa910 (ecx = 1) and 0x4472ea0, and element +0x4a8 +=
   amount (signed, same overflow handling);
6. leg 2 takes its amount from slot 0x64e7160 (0x4479470) and debits like
   leg 1 without the balance check;
7. on the 0x5582180 -> 0x55817e0 -> 0x5580d10 path, 0x5582180 passes
   ecx = 0, 0x55817e0 keeps rcx in r12 and passes it as stack argument 0
   with r8d = 0, so 0x5580d10 returns tag 0x1a2 before either leg runs.

Labels such as debit, credit, balance and vault are inferences. The captured
binary is not executed. objdump and readelf are not started. Addresses are
ELF virtual addresses.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import (RELATIVE, TARGET, direct_calls, fixed, frame, read_va,
                                 relative_relocations, rip_target)

PACKET = ROOT / 'research/work-items/RE-008-move-token-leg-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

LEG = 0x54df920
MOVE = 0x5580d10
CALLER = 0x55817e0
OUTER = 0x5582180
SLOTS = {0x64e5078: 0x446bdd0, 0x64e7170: 0x447db40, 0x64e5af8: 0x3bf4b00,
         0x64e7160: 0x4479470, 0x64e64a0: 0x3bf4fa0, 0x64e4ea8: 0x4524e40}
LOCATIONS = {0x648b990: ('l1/src/dex_registry/clearinghouses.rs', 11, 29),
             0x648ba50: ('l1/src/qtys/impl_ntl.rs', 70, 1),
             0x64a9900: ('l1/src/qtys/mod.rs', 847, 1)}

FIXED = {
    0x54df94b: '483b96d0070000',        # cmp rdx, [rsi+0x7d0]       (cls length)
    0x54df972: '4c69f210050000',        # imul r14, rdx, 0x510
    0x54df979: '66c74424505601',        # error tag 0x156
    0x54df994: '4b8b443458',            # mov rax, [r12+r14+0x58]
    0x54df9b2: '498b9d180a0000',        # mov rbx, [r13+0xa18]       (Locus vlt)
    0x54dfb35: '4180bfb700000000',      # cmp byte [r15+0xb7], 0
    0x54dfb52: '4983ff02',              # cmp r15, 2                 (leg 2)
    0x54dfb74: 'ba02000000',            # mov edx, 2
    0x54dfba4: '4885c0',                # test rax, rax              (amount sign)
    0x54dfba7: '0f885c070000',          # js 0x54e0309               (unwrap panic)
    0x54dfbad: 'b964000000',            # mov ecx, 100
    0x54dfbb5: '48f7e1',                # mul rcx
    0x54dfbb8: '400f90c6',              # seto sil
    0x54dfbcd: '66bd0601',              # mov bp, 0x106              (overflow tag)
    0x54dfbe0: '4983ff01',              # cmp r15, 1                 (leg 1)
    0x54dfc05: '66bd3400',              # mov bp, 0x34               (short balance)
    0x54dfc09: '4839c8',                # cmp rax, rcx
    0x54dfc0c: '0f82c0000000',          # jb -> return
    0x54dfc14: '498dbd80000000',        # lea rdi, [r13+0x80]        (Locus scl)
    0x54dfc36: '66bda201',              # mov bp, 0x1a2
    0x54dfc3d: '490f4fc6',              # cmovg rax, r14
    0x54dfc41: '0f8e8b000000',          # jle -> return 0x1a2        (amount <= 0)
    0x54dfc85: 'f2410f598404e0040000',  # mulsd xmm0, [elem+0x4e0]
    0x54dfd28: '48b9ae47e17a14ae4701',  # movabs rcx, 0x147ae147ae147ae (i64::MAX / 100)
    0x54dfe69: '4983ff02',              # cmp r15, 2
    0x54dfe73: '4983ff01',              # cmp r15, 1
    0x54dfeb3: '4939c6',                # cmp r14, rax               (amount vs balance)
    0x54dfebb: '0f8e40020000',          # jle 0x54e0101              (leg 1 debit)
    0x54dfec1: '66c74424503400',        # tag 0x34
    0x54dff40: 'b901000000',            # mov ecx, 1
    0x54dff80: '498b86a8040000',        # mov rax, [r14+0x4a8]
    0x54dff8a: '4d01fe',                # add r14, r15               (leg 0 credit)
    0x54dff8d: '0f80ec020000',          # jo -> saturate
    0x54dff93: '4c89b1a8040000',        # mov [rcx+0x4a8], r14
    0x54e0088: '4c8bb2a8040000',        # mov r14, [rdx+0x4a8]
    0x54e0092: '4c29f8',                # sub rax, r15               (leg 2 debit)
    0x54e0095: '0f807a010000',          # jo -> saturate
    0x54e00a5: '488982a8040000',        # mov [rdx+0x4a8], rax
    0x54e011a: '498b97a8040000',        # mov rdx, [r15+0x4a8]
    0x54e0124: '4c29f0',                # sub rax, r14               (leg 1 debit)
    0x54e0127: '0f801e010000',          # jo -> saturate
    0x54e012d: '498987a8040000',        # mov [r15+0x4a8], rax
    0x54e00eb: '6641892e',              # mov [r14], bp              (result tag)
    0x54e0232: '4c0f40f0',              # cmovo r14, rax             (saturate)
    0x54e01a5: '48b94b598638d6c56d34',  # movabs rcx, 0x346dc5d63886594b (/10000)
    0x54e01b5: '48c1ea0b',              # shr rdx, 11
    0x54e01c0: '4801d0',                # add rax, rdx
    0x54e01ce: '49894618',              # mov [r14+0x18], rax
    # 0x5580d10 early exit
    0x5580d7e: '4c3bbc24b0010000',      # cmp r15, [rsp+0x1b0]       (stack arg 0)
    0x5580d88: '4d85ff',                # test r15, r15
    0x5580d91: '483bac24b8010000',      # cmp rbp, [rsp+0x1b8]       (stack arg 1)
    0x558136b: '49c7450800000000',      # [r13+8] = 0
    0x5581373: '6641c74500a201',        # [r13] = 0x1a2
    0x55812a9: '41b801000000',          # r8d = 1 before the first leg
    0x558134a: '4531c0',                # r8d = 0 before the second leg
    # 0x55817e0 -> 0x5580d10
    0x55817f4: '4989cc',                # mov r12, rcx
    0x5581bfe: '4c892424',              # mov [rsp], r12             (stack arg 0)
    0x5581bf9: '4c896c2408',            # mov [rsp+8], r13           (stack arg 1)
    0x5581c19: '4531c0',                # xor r8d, r8d
    # 0x5582180 -> 0x55817e0
    0x558310a: '31c9',                  # xor ecx, ecx
}
CALLS = ((0x55812c0, LEG), (0x5581350, LEG), (0x5581c1c, MOVE), (0x5583117, CALLER),
         (0x54dff4b, 0x3bfa910), (0x54dff78, 0x4472ea0), (0x54e00bf, 0x54e0ec0),
         (0x54e014a, 0x54e0ec0), (0x54dfecd, 0x5630000))
REFERENCES = (
    (0x54dfb79, b'\xff\x15', 6, 0x64e7160),
    (0x54dfbf1, b'\xff\x15', 6, 0x64e5078),
    (0x54dfc26, b'\xff\x15', 6, 0x64e64a0),
    (0x54dfead, b'\xff\x15', 6, 0x64e5078),
    (0x54dff0f, b'\xff\x15', 6, 0x64e5af8),
    (0x54e007d, b'\xff\x15', 6, 0x64e7170),
    (0x54e0114, b'\xff\x15', 6, 0x64e7170),
    (0x54e0238, b'\xff\x15', 6, 0x64e4ea8),
    (0x54e022b, b'\x48\x8d\x35', 7, 0x648ba50),
    (0x54e02f0, b'\x4c\x8d\x05', 7, 0x648b990),
    (0x54e0317, b'\x4c\x8d\x05', 7, 0x64a9900),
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



def _exact_tables():
    _exact_int(CALLER, "caller", 1 << 64, -(1 << 63))
    _exact_tuple(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(LEG, "leg", 1 << 64, -(1 << 63))
    _exact_dict(LOCATIONS, "locations")
    _exact_pinned(LOCATIONS, "locations")
    _exact_int(MOVE, "move", 1 << 64, -(1 << 63))
    _exact_int(OUTER, "outer", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_path(TARGET, "target")

def call_target(data, va):
    _exact_data(data)
    _exact_int(va, "address")
    _exact_tables()
    raw = read_va(data, va, 5)
    if raw[0] != 0xe8:
        raise ValueError(f'call at {va:#x} changed')
    return va + 5 + struct.unpack_from('<i', raw, 1)[0]


def location(data, rel, va):
    _exact_data(data)
    _exact_rel(rel)
    _exact_int(va, "address")
    _exact_tables()
    length, line, col = struct.unpack('<QII', read_va(data, va + 8, 16))
    return read_va(data, rel[va], length).decode(), line, col


def bind(data, fdes):
    _exact_data(data)
    _exact_fdes(fdes)
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, target in CALLS:
        if call_target(data, va) != target:
            raise ValueError(f'call at {va:#x} changed')
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in SLOTS.items():
        if rel.get(slot) != target:
            raise ValueError(f'slot {slot:#x} relocation changed')
    for va, expect in LOCATIONS.items():
        if location(data, rel, va) != expect:
            raise ValueError(f'Location {va:#x} changed')
    for fn, va in ((LEG, 0x54dfc36), (LEG, 0x54e012d), (MOVE, 0x5580d7e), (CALLER, 0x5581bfe),
                   (OUTER, 0x558310a)):
        if frame(fdes, va) != fn:
            raise ValueError(f'{va:#x} left {fn:#x}')
    if 0x346dc5d63886594b * 10000 >> 75 != 1:
        raise ValueError('divisor constant changed')
    leg_calls = direct_calls(data, LEG)

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'leg_0x54df920': {
            'direct_calls': len(leg_calls),
            'arguments': 'rsi box, rdx clearinghouse index, rcx 20-byte key, r8 leg (0/1/2), r9 signed amount',
            'index_check': hex(0x54df94b) + ' rdx < box +0x7d0 (Locus cls length), else %s:%d:%d unwrap panic, tag 0x156'
                           % LOCATIONS[0x648b990],
            'element': 'box +0x7c8 + index * 0x510; reads +0x58; key looked up in Locus vlt (box +0xa18), entry byte +0xb7',
            'negative_amount': hex(0x54dfba7) + ' js -> Result::unwrap panic at %s:%d:%d' % LOCATIONS[0x64a9900],
            'overflow_x100': hex(0x54dfbcd) + ' amount * 100 overflows -> tag 0x106',
            'non_positive': hex(0x54dfc41) + ' amount <= 0 -> tag 0x1a2, no move',
            'leg_1': 'balance slot 0x64e5078 -> 0x446bdd0 below amount -> tag 0x34; else slot 0x64e7170 -> 0x447db40, '
                     'element +0x4a8 -= amount (%s)' % hex(0x54e0124),
            'leg_0': 'slot 0x64e5af8 -> 0x3bf4b00 on Locus scl (box +0x80) must pass, then 0x3bfa910 (ecx 1), '
                     '0x4472ea0, element +0x4a8 += amount (%s)' % hex(0x54dff8a),
            'leg_2': 'amount from slot 0x64e7160 -> 0x4479470 (edx 2), then debit as leg 1 without the balance check',
            'overflow': 'signed overflow on +0x4a8 saturates (%s cmovo) and is recorded at %s:%d:%d via slot 0x64e4ea8'
                        % ((hex(0x54e0232),) + LOCATIONS[0x648ba50]),
        },
        'move_0x5580d10_legs': {
            'first': hex(0x55812c0) + ' r8d = 1 (failure: move_token to_spot)',
            'second': hex(0x5581350) + ' r8d = 0 (failure: move_token from_spot)',
            'early_exit': 'r8 == [rsp+0x1b0] (stack arg 0) and (r8 == 0 or r9 == [rsp+0x1b8]) -> [out] = 0x1a2, 0',
        },
        'path_0x5582180': {
            'outer': hex(0x558310a) + ' ecx = 0 before call ' + hex(0x5583117),
            'caller': hex(0x55817f4) + ' r12 = rcx; ' + hex(0x5581bfe) + ' stack arg 0 = r12; '
                      + hex(0x5581c19) + ' r8d = 0; call ' + hex(0x5581c1c),
            'result': 'r8 == arg 0 == 0 -> 0x5580d10 returns tag 0x1a2 before either leg; no token moves on this path',
        },
        'gates_changed': False,
    }


def render(result):
    _exact_result(result)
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
    print('leg calls=%d' % result['leg_0x54df920']['direct_calls'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
