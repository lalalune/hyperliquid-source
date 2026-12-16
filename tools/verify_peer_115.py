#!/usr/bin/env python3
"""Bind the node #115 verify_peer future 0x2ae0920 and how its caller handles the result (29th stage).

The 28th stage found that each 10-second tick of the lu.rs unfold stream makes
the caller in 0x2accee0 poll 0x2ae0920, which writes a request named
verify_peer with a dword at +0x22 and 4001 at +0x26. This tool binds:

1. the future's resume table 0x604058 (five states) and its start state: it
   copies the dword at +0x1 (written by the caller from state +0x1268) and
   awaits 0x2ae0100 first;
2. 0x2ae0100 writes the name gossip_rpc_request (18 bytes) and 10.0 at +0x470;
3. only when that result tag is 0x44 does 0x2ae0920 write the verify_peer
   request: +0x10 name (11 bytes), +0x20 word 0, +0x22 the dword, +0x26 word
   0xfa1 (4001), +0x110 the f64 5.0;
4. a 5-second deadline: CLOCK_MONOTONIC now plus 5.0 converted by 0x15ed960,
   a Tokio sleep (timer-disabled panic text, 0x73 bytes), the inner future
   polled by 0x2b782e0, and the sleep polled through slot 0x64e1358; on
   expiry the name is formatted with the lu::timeout template and the result
   tag is 0x34; an inner result 2 also gives 0x34; other results give 0x44;
5. the caller 0x2accee0: on 0x44 with a zero success counter (+0x1250) it
   calls 0x4fac470 ("marking node_ip as verified", 27 bytes) with the dword,
   then increments the counter (saturating); any other non-pending tag
   formats "peer verification failed: {}", records "dropping connection"
   (19 bytes) with the dword, the counter and 12 bytes at +0x126c, and
   releases the unfold seed at +0x1248.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-verify-peer-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

VERIFY = 0x2ae0920
GOSSIP_RPC = 0x2ae0100
MARK_VERIFIED = 0x4fac470
RESUME_TABLE = 0x604058
RESUME_TARGETS = (0x2ae094d, 0x2ae11ae, 0x2ae11bb, 0x2ae096d, 0x2ae099d)
FIVE = 0x4593d0

STRINGS = {
    0x605ad5: b'verify_peer',
    0x605aac: b'gossip_rpc_request',
    0x919921: b'marking node_ip as verified',
    0x6056de: b'dropping connection',
    0x44900c: b'\x1apeer verification failed: \xc0\x00',
    0x4326d0: b'\x0clu::timeout ',
    0x94ca6b: b'A Tokio 1.x context was found, but timers are disabled.',
}
SLOTS = {
    0x64e0f70: 0x15ed960,   # seconds conversion (#5861)
    0x64e0848: 0x5cf2b50,   # runtime handle
    0x64e1358: 0x5ce94c0,   # sleep poll
    0x64e7340: MARK_VERIFIED,
}

FIXED = {
    # resume dispatch on the state byte
    0x2ae093a: '0fb606',                      # movzx eax, byte [rsi]
    # start state: copy the caller's dword, await 0x2ae0100
    0x2ae094d: '8b4301',                      # mov eax, [rbx+1]
    0x2ae0950: '894305',                      # mov [rbx+5], eax
    0x2ae0957: '894309',                      # mov [rbx+9], eax
    0x2ae095a: '48c7431001000000',            # mov qword [rbx+0x10], 1
    0x2ae0962: '48894b28',                    # mov [rbx+0x28], rcx (&+9)
    0x2ae098c: '4080fd45',                    # cmp bpl, 0x45 (pending)
    0x2ae0b0e: '4080fd44',                    # cmp bpl, 0x44
    0x2ae0b12: '0f85d1050000',                # jne 0x2ae10e9 (pass the tag on)
    # verify_peer request
    0x2ae0b4c: '8b4305',                      # mov eax, [rbx+5]
    0x2ae0b56: '4c896310',                    # mov [rbx+0x10], r12 (name)
    0x2ae0b5a: '48c743180b000000',            # mov qword [rbx+0x18], 11
    0x2ae0b62: '66c743200000',                # mov word [rbx+0x20], 0
    0x2ae0b68: '894322',                      # mov [rbx+0x22], eax
    0x2ae0b6b: '66c74326a10f',                # mov word [rbx+0x26], 0xfa1
    0x2ae0b78: '48b80000000000001440',        # movabs rax, 5.0
    0x2ae0b82: '488983' '10010000',           # mov [rbx+0x110], rax
    # deadline
    0x2ae0c6c: 'bf01000000',                  # mov edi, 1 (CLOCK_MONOTONIC)
    0x2ae0c88: 'f20f1083a0030000',            # movsd xmm0, [rbx+0x3a0] (5.0)
    0x2ae0d39: '81b990000000' '00ca9a3b',       # cmp dword [rcx+0x90], 1e9 (timers disabled)
    # inner poll and sleep poll
    0x2ae0e82: '4983fe03',                    # cmp r14, 3 (inner pending)
    0x2ae0ea4: '84c0',                        # test al, al (sleep pending)
    0x2ae1003: '4183fe02',                    # cmp r14d, 2
    0x2ae1012: '40b534',                      # mov bpl, 0x34
    0x2ae10c7: '40b544',                      # mov bpl, 0x44
    0x2ae11a1: 'be73000000',                  # mov esi, 0x73 (panic text length)
    # 0x2ae0100 head
    0x2ae015e: '48c7434012000000',            # mov qword [rbx+0x40], 18
    0x2ae0175: '48b80000000000002440',        # movabs rax, 10.0
    0x2ae017f: '4889837004' '0000',           # mov [rbx+0x470], rax
    # caller 0x2accee0: build and poll the future
    0x2ad0260: '8b8368120000',                # mov eax, [rbx+0x1268]
    0x2ad0266: 'c6838812000000',              # mov byte [rbx+0x1288], 0
    0x2ad026d: '898389120000',                # mov [rbx+0x1289], eax
    0x2ad0298: '4080fd45',                    # cmp bpl, 0x45
    # caller: success
    0x2ad0302: '4080fd44',                    # cmp bpl, 0x44
    0x2ad0306: '0f8513020000',                # jne 0x2ad051f (failure)
    0x2ad030c: '488b8350120000',              # mov rax, [rbx+0x1250]
    0x2ad0313: '4885c0',                      # test rax, rax
    0x2ad0316: '7521',                        # jne 0x2ad0339 (skip marking)
    0x2ad031f: '8bb368120000',                # mov esi, [rbx+0x1268]
    0x2ad0339: '48ffc0',                      # inc rax
    0x2ad033c: '48c7c1ffffffff',              # mov rcx, -1
    0x2ad0343: '480f45c8',                    # cmovne rcx, rax (saturate)
    0x2ad0347: '48898b50120000',              # mov [rbx+0x1250], rcx
    # caller: failure
    0x2ad0605: '8b8368120000',                # mov eax, [rbx+0x1268]
    0x2ad0623: '488b8b50120000',              # mov rcx, [rbx+0x1250]
    0x2ad062a: '488b936c120000',              # mov rdx, [rbx+0x126c]
    0x2ad0631: '8bb374120000',                # mov esi, [rbx+0x1274]
    0x2ad0655: '48c78424f00200' '0013000000', # mov qword [rsp+0x2f0], 19
    0x2ad06e4: '4c8bb348120000',              # mov r14, [rbx+0x1248] (seed)
    # 0x4fac470: log text with the dword
    0x4fac47a: '89f5',                        # mov ebp, esi
    0x4fac4a9: '48c74424181b000000',          # mov qword [rsp+0x18], 27
    0x4fac4b2: '896c2420',                    # mov [rsp+0x20], ebp
}
RIP_REFS = (
    # (instruction va, prefix, length, target)
    (0x2ae093d, b'\x48\x8d\x0d', 7, RESUME_TABLE),
    (0x2ae0b4f, b'\x4c\x8d\x25', 7, 0x605ad5),
    (0x2ae0c90, b'\xff\x15', 6, 0x64e0f70),
    (0x2ae0d0e, b'\x48\x8d\x3d', 7, 0x6447128),
    (0x2ae0d15, b'\xff\x15', 6, 0x64e0848),
    (0x2ae0e9e, b'\xff\x15', 6, 0x64e1358),
    (0x2ae0f2e, b'\x48\x8d\x3d', 7, 0x4326d0),
    (0x2ae1193, b'\x48\x8d\x3d', 7, 0x94ca6b),
    (0x2ae119a, b'\x48\x8d\x15', 7, 0x6447128),
    (0x2ae0153, b'\x4c\x8d\x35', 7, 0x605aac),
    (0x2ad0590, b'\x48\x8d\x35', 7, 0x44900c),
    (0x2ad0646, b'\x48\x8d\x15', 7, 0x6056de),
    (0x2ad032c, b'\xff\x15', 6, 0x64e7340),
    (0x4fac49d, b'\x48\x8d\x05', 7, 0x919921),
)
DIRECT_CALLS = (
    (0x2ae097f, GOSSIP_RPC),
    (0x2ae0c71, 0x5c842e0),     # clock_gettime wrapper
    (0x2ae0e75, 0x2b782e0),     # inner poll
    (0x2ae0f3d, 0x2b41590),     # format
    (0x2ad028b, VERIFY),
    (0x2ad0683, 0x2d4e730),     # event record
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
    _exact_tuple(DIRECT_CALLS, "direct calls")
    _exact_pinned(DIRECT_CALLS, "direct calls")
    _exact_int(FIVE, "five", 1 << 512, -(1 << 512))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(GOSSIP_RPC, "gossip rpc", 1 << 512, -(1 << 512))
    _exact_int(MARK_VERIFIED, "mark verified", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_str(RELATIVE, "relative")
    _exact_int(RESUME_TABLE, "resume table", 1 << 512, -(1 << 512))
    _exact_tuple(RESUME_TARGETS, "resume targets")
    _exact_pinned(RESUME_TARGETS, "resume targets")
    _exact_tuple(RIP_REFS, "rip refs")
    _exact_pinned(RIP_REFS, "rip refs")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")
    _exact_int(VERIFY, "verify", 1 << 512, -(1 << 512))

def read_va(data, va, size):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    matches = [s for s in sections(data)
               if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = matches[0]['offset'] + va - matches[0]['address']
    return data[off:off + size]


def relative_relocations(data):
    _exact_image_data(data, "data")
    rel = {}
    for sec in sections(data):
        if sec['type'] != 4:
            continue
        if sec['size'] % 24:
            raise ValueError(f"relocation section {sec['name']} is truncated")
        for va, info, addend in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
            if info & 0xffffffff == 8:
                rel[va] = addend
    return rel


def direct_calls(data, target):
    _exact_image_data(data, "data")
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    sec = next(s for s in sections(data) if s['name'] == '.text')
    code = data[sec['offset']:sec['offset'] + sec['size']]
    out = []
    for m in re.finditer(rb'\xe8', code):
        i = m.start()
        if i + 5 <= len(code) and sec['address'] + i + 5 + struct.unpack_from('<i', code, i + 1)[0] == target:
            out.append(sec['address'] + i)
    return out


def bind(data):
    _exact_image_data(data, "data")
    _exact_tables()
    for va, expect in FIXED.items():
        if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
            raise ValueError(f'instruction at {va:#x} changed')
    for va, prefix, length, target in RIP_REFS:
        raw = read_va(data, va, length)
        if raw[:len(prefix)] != prefix or va + length + struct.unpack_from('<i', raw, len(prefix))[0] != target:
            raise ValueError(f'reference at {va:#x} changed')
    for va, target in DIRECT_CALLS:
        raw = read_va(data, va, 5)
        if raw[0] != 0xe8 or va + 5 + struct.unpack_from('<i', raw, 1)[0] != target:
            raise ValueError(f'call at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in SLOTS.items():
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')
    for va, text in STRINGS.items():
        if read_va(data, va, len(text)) != text:
            raise ValueError(f'string at {va:#x} changed')
    table = read_va(data, RESUME_TABLE, 4 * len(RESUME_TARGETS))
    targets = tuple(RESUME_TABLE + struct.unpack_from('<i', table, 4 * i)[0] for i in range(len(RESUME_TARGETS)))
    if targets != RESUME_TARGETS:
        raise ValueError('resume table changed')
    five = struct.unpack('<d', read_va(data, FIVE, 8))[0]
    if five != 5.0:
        raise ValueError('timeout constant changed')
    verify_calls = direct_calls(data, VERIFY)
    gossip_calls = direct_calls(data, GOSSIP_RPC)
    mark_calls = direct_calls(data, MARK_VERIFIED)

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'transport',
        'resume_table': {'table': hex(RESUME_TABLE), 'targets': [hex(t) for t in targets]},
        'start_state': {
            'copies': '+0x1 dword -> +0x5 and +0x9; +0x10 = 1; +0x28 = &+0x9',
            'awaits': hex(GOSSIP_RPC) + ' (name gossip_rpc_request, 18 bytes; 10.0 at +0x470)',
            'pending_tag': '0x45',
            'continue_tag': '0x44; any other tag is returned as is',
        },
        'request': {
            'name': 'verify_peer (11 bytes) at +0x10/+0x18',
            'address': '+0x20 word 0, +0x22 dword from +0x5, +0x26 word 0xfa1 (4001)',
            'timeout_seconds': five,
        },
        'deadline': {
            'clock': 'clock id 1 via 0x5c842e0, stored at +0x378',
            'conversion': 'slot 0x64e0f70 -> 0x15ed960',
            'timer_check': 'runtime field +0x90 == 1e9 -> panic text 0x94ca6b (0x73 bytes), Location 0x6447128',
            'inner_poll': '0x2b782e0 on +0x188; 3 = pending',
            'sleep_poll': 'slot 0x64e1358 -> 0x5ce94c0; 0 = expired',
            'on_expiry': 'format lu::timeout template 0x4326d0 with the name; result tag 0x34',
            'inner_result_2': 'result tag 0x34',
            'inner_result_other': 'result tag 0x44',
        },
        'caller': {
            'fn': '0x2accee0',
            'argument': '+0x1268 dword -> future +0x1289 (future at +0x1288)',
            'on_0x44': 'if +0x1250 == 0: slot 0x64e7340 -> 0x4fac470 ("marking node_ip as verified", the dword); '
                       'then +0x1250 += 1 saturating',
            'on_other': '"peer verification failed: {}" (0x44900c); event "dropping connection" (19 bytes) '
                        'with the dword, +0x1250 and +0x126c..+0x1278 via 0x2d4e730; seed +0x1248 released',
        },
        'census': {
            'direct_calls_to_verify': [hex(v) for v in verify_calls],
            'direct_calls_to_gossip_rpc': [hex(v) for v in gossip_calls],
            'direct_calls_to_mark_verified': [hex(v) for v in mark_calls],
        },
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    result = bind(binary.read_bytes())
    output.mkdir(parents=True, exist_ok=True)
    (output / 'evidence.json').write_bytes(render(result))
    return result


def main(argv=None):
    if type(argv) is not list or any(type(_a) is not str for _a in argv):
        raise ValueError("argv must be an exact list of exact text")
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    c = result['census']
    print(f"verify_calls={len(c['direct_calls_to_verify'])} gossip_calls={len(c['direct_calls_to_gossip_rpc'])}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
