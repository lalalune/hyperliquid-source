#!/usr/bin/env python3
"""Bind the node #115 `handle_request_rate_limiter` observer (23rd stage).

Continues #5954, which found that 0x2f19520 builds an observer named
`handle_request_rate_limiter` and moves it 8 bytes into its output. This tool
binds:

1. the cell: 0x2f19520 is the initializer of a lazy cell at 0x64f3a18 (value
   word relocated to it, state dword +0x270 = 3 at rest); it is not called
   directly. Its 0x270-byte value is a lock byte (+0x0), the observer
   (+0x8..+0x268) and a qword +0x268 (initial 1). The observer is built with
   a = 0.001 and selector 0, then +0x0 = 1, +0x8 = 2.0 (the #5865 getter
   pattern), and observer +0x1f8 = 6000;
2. the only user: GOT slot 0x64e8920 is loaded three times, all in
   0x2e3ed10, an info_server request handler; it passes the cell to
   0x15494d0 (slot 0x64e1030, one call) with an f64 built from two clock
   reads (0x5c842e0 with edi = 1, then 0x5c84210);
3. the wrapper 0x15494d0: k = 1 when N = cell +0x268 < 2000, else N / 2000;
   it records only when 0x1562120(k) returns true (thread-local random value
   modulo k == 0); it takes the lock byte, records the value with count k
   through 0x1547530, then, when the observer's rollover flag (+0x10) is 1,
   clears it and stores the rolled-over window's summed count (observer
   +0x18) as the new N. The comparisons N >= 2001 with calls < 200, and
   calls > 20000 only choose whether that store comes before or after the
   unlock;
4. the record entry 0x1547530 fills observer +0x10 = 1, +0x18 = window +0x78
   (saturating sum of counts), +0x20 = window +0x80 (saturating call count)
   when a window rolls over.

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
PACKET = ROOT / 'research/work-items/RE-008-request-rate-limiter-observer-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

INIT = 0x2f19520
CELL, CELL_SLOT = 0x64f3a18, 0x64e8920
HANDLER = 0x2e3ed10
WRAPPER, WRAPPER_SLOT = 0x15494d0, 0x64e1030
SAMPLE, SAMPLE_SLOT = 0x1562120, 0x64e1028
RECORD, RECORD_SLOT = 0x1547530, 0x64e1010
CTOR, CTOR_SLOT = 0x1548bb0, 0x64e1020
NAME = (0x644408, b'handle_request_rate_limiter')
A_CONST = 0x459af0
MAGIC = 0x20c49ba5e353f7d

FIXED = {
    # initializer 0x2f19520
    0x2f19543: 'b91b000000',                    # mov ecx, 27              (name length)
    0x2f1954b: '31f6',                          # xor esi, esi             (selector 0)
    0x2f19553: '48c7042401000000',              # mov qword [rsp], 1       (observer +0x0)
    0x2f1955b: '48b80000000000000040',          # movabs rax, 2.0          (observer +0x8)
    0x2f195f1: 'c60300',                        # mov byte [rbx], 0        (lock byte)
    0x2f195f4: '488d7b01',                      # lea rdi, [rbx+1]
    0x2f195fb: 'baff010000',                    # mov edx, 0x1ff
    0x2f19603: '48c7830002000070170000',        # mov qword [rbx+0x200], 6000 (observer +0x1f8)
    0x2f1960e: '48c7836802000001000000',        # mov qword [rbx+0x268], 1    (N)
    # wrapper 0x15494d0
    0x15494e2: '4c8bbf68020000',                # mov r15, [rdi+0x268]     (N)
    0x15494e9: '41be01000000',                  # mov r14d, 1
    0x15494ef: '4981ffd0070000',                # cmp r15, 2000
    0x15494f6: '7217',                          # jb -> k = 1
    0x15494fb: '48c1e804',                      # shr rax, 4
    0x15494ff: '48b97d3f355eba490c02',          # movabs rcx, MAGIC
    0x1549509: '48f7e1',                        # mul rcx
    0x154950c: '4989d6',                        # mov r14, rdx             (k = N / 2000)
    0x154950f: '4c89f7',                        # mov rdi, r14
    0x1549518: '84c0',                          # test al, al
    0x154951a: '0f8490000000',                  # je ret                   (not sampled)
    0x1549520: 'b101',                          # mov cl, 1
    0x1549524: 'f00fb00b',                      # lock cmpxchg [rbx], cl   (lock)
    0x154952e: '488d7b08',                      # lea rdi, [rbx+8]         (observer)
    0x1549538: '4c89f6',                        # mov rsi, r14             (count = k)
    0x1549541: '488b4b18',                      # mov rcx, [rbx+0x18]      (observer +0x10)
    0x1549545: '4c8b7320',                      # mov r14, [rbx+0x20]      (observer +0x18)
    0x1549549: '488b4328',                      # mov rax, [rbx+0x28]      (observer +0x20)
    0x154954d: '48c7431800000000',              # mov qword [rbx+0x18], 0
    0x1549555: '4883f901',                      # cmp rcx, 1
    0x1549559: '7526',                          # jne unlock
    0x154955b: '4981ffd1070000',                # cmp r15, 2001
    0x1549565: '483dc8000000',                  # cmp rax, 200
    0x154956e: '483d204e0000',                  # cmp rax, 20000
    0x154957a: '4c89b368020000',                # mov [rbx+0x268], r14     (store before unlock)
    0x15495a9: '4c89b368020000',                # mov [rbx+0x268], r14     (store after unlock)
    # sampling predicate 0x1562120
    0x1562284: '48f7f3',                        # div rbx                  (random % k)
    0x156228e: 'f7f3',                          # div ebx
    0x1562290: '4885d2',                        # test rdx, rdx
    0x1562293: '0f94c0',                        # sete al
    # record entry 0x1547530: window counters and rollover output
    0x1547852: '4c037378',                      # add r14, [rbx+0x78]      (window count sum)
    0x1547870: '488b9380000000',                # mov rdx, [rbx+0x80]
    0x1547877: '48ffc2',                        # inc rdx                  (window calls)
    0x1547aa7: '488b6b78',                      # mov rbp, [rbx+0x78]
    0x1547aab: '488bb380000000',                # mov rsi, [rbx+0x80]
    0x15482b2: '4889ac24e0010000',              # mov [rsp+0x1e0], rbp
    0x15482ba: '4889b424e8010000',              # mov [rsp+0x1e8], rsi
    0x1547bc3: '4883bc24d001000002',            # cmp qword [rsp+0x1d0], 2 (None)
    0x1547bd2: '488bac24e0010000',              # mov rbp, [rsp+0x1e0]
    0x1547bda: '488bb424e8010000',              # mov rsi, [rsp+0x1e8]
    0x1547bf2: '48c7431001000000',              # mov qword [rbx+0x10], 1
    0x1547bfa: '48896b18',                      # mov [rbx+0x18], rbp
    0x1547bfe: '48897320',                      # mov [rbx+0x20], rsi
    # handler 0x2e3ed10
    0x2e3fc5e: 'bf01000000',                    # mov edi, 1               (clock id)
    0x2e3fcd2: '8b8770020000',                  # mov eax, [rdi+0x270]     (cell state)
    0x2e3fd51: '4084ed',                        # test bpl, bpl            (rax of the wrapper unused)
}
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x2f19531, b'\x48\x8d\x15', 7, NAME[0]),
    (0x2f1953b, b'\xf2\x0f\x10\x05', 8, A_CONST),
    (0x2f1954d, b'\xff\x15', 6, CTOR_SLOT),
    (0x1549512, b'\xff\x15', 6, SAMPLE_SLOT),
    (0x154953b, b'\xff\x15', 6, RECORD_SLOT),
    (0x2e3fc63, b'\xe8', 5, 0x5c842e0),
    (0x2e3fca2, b'\xe8', 5, 0x5c84210),
    (0x2e3fccb, b'\x48\x8b\x3d', 7, CELL_SLOT),
    (0x2e3fd2f, b'\x48\x8b\x3d', 7, CELL_SLOT),
    (0x2e3fd44, b'\x48\x8b\x3d', 7, CELL_SLOT),
    (0x2e3fd4b, b'\xff\x15', 6, WRAPPER_SLOT),
)
RELOCATIONS = {CELL: INIT, CELL_SLOT: CELL, WRAPPER_SLOT: WRAPPER, SAMPLE_SLOT: SAMPLE,
               RECORD_SLOT: RECORD, CTOR_SLOT: CTOR}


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
    _exact_int(A_CONST, "a const", 1 << 512, -(1 << 512))
    _exact_int(CELL, "cell", 1 << 512, -(1 << 512))
    _exact_int(CELL_SLOT, "cell slot", 1 << 512, -(1 << 512))
    _exact_int(CTOR, "ctor", 1 << 512, -(1 << 512))
    _exact_int(CTOR_SLOT, "ctor slot", 1 << 512, -(1 << 512))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(HANDLER, "handler", 1 << 512, -(1 << 512))
    _exact_int(INIT, "init", 1 << 512, -(1 << 512))
    _exact_int(MAGIC, "magic", 1 << 512, -(1 << 512))
    _exact_tuple(NAME, "name")
    _exact_pinned(NAME, "name")
    _exact_path(PACKET, "packet")
    _exact_int(RECORD, "record", 1 << 512, -(1 << 512))
    _exact_int(RECORD_SLOT, "record slot", 1 << 512, -(1 << 512))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCATIONS, "relocations")
    _exact_pinned(RELOCATIONS, "relocations")
    _exact_path(ROOT, "root")
    _exact_int(SAMPLE, "sample", 1 << 512, -(1 << 512))
    _exact_int(SAMPLE_SLOT, "sample slot", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_int(WRAPPER, "wrapper", 1 << 512, -(1 << 512))
    _exact_int(WRAPPER_SLOT, "wrapper slot", 1 << 512, -(1 << 512))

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


def fixed(data, va, expect):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(expect, "expect")
    if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
        raise ValueError(f'instruction at {va:#x} changed')


def rip_target(data, va, prefix, length):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_image_data(prefix, "prefix")
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    raw = read_va(data, va, length)
    if raw[:len(prefix)] != prefix:
        raise ValueError(f'instruction at {va:#x} changed')
    return va + length + struct.unpack_from('<i', raw, len(prefix))[0]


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


def text(data):
    _exact_image_data(data, "data")
    sec = next(s for s in sections(data) if s['name'] == '.text')
    return sec['address'], data[sec['offset']:sec['offset'] + sec['size']]


def rip_sites(data, pattern, target, length):
    """Sites of `pattern` + rel32 whose RIP-relative target is `target`."""
    _exact_image_data(data, "data")
    _exact_image_data(pattern, "pattern")
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    base, code = text(data)
    out = []
    for m in re.finditer(pattern, code):
        i = m.start()
        if i + length <= len(code) and base + i + length + struct.unpack_from('<i', code, i + length - 4)[0] == target:
            out.append(base + i)
    return out


def frame_of(fdes, va):
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    for f in fdes:
        if f['start'] <= va < f['end']:
            return f['start']
    raise ValueError(f'{va:#x} has no FDE')


def stride(n):
    """Model of 0x15494e2..0x154950c: k = 1 below 2000, else ((n >> 4) * MAGIC) >> 64."""
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    return 1 if n < 2000 else ((n >> 4) * MAGIC) >> 64


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in RELOCATIONS.items():
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')
    if [k for k, v in rel.items() if v == INIT] != [CELL]:
        raise ValueError('initializer is referenced from more than the cell')
    if {k: v for k, v in rel.items() if CELL <= v < CELL + 0x278} != {CELL_SLOT: CELL}:
        raise ValueError('another relocation points into the cell')
    if read_va(data, NAME[0], len(NAME[1])) != NAME[1]:
        raise ValueError('observer name changed')
    a_value = struct.unpack('<d', read_va(data, A_CONST, 8))[0]
    state = struct.unpack('<I', read_va(data, CELL + 0x270, 4))[0]
    if a_value != 0.001 or state != 3:
        raise ValueError('cell constants changed')

    cell_loads = rip_sites(data, rb'[\x48\x4c]\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', CELL_SLOT, 7)
    wrapper_calls = rip_sites(data, rb'\xff\x15', WRAPPER_SLOT, 6)
    init_calls = rip_sites(data, rb'\xe8', INIT, 5)
    name_refs = rip_sites(data, rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', NAME[0], 7)
    load_frames = sorted({frame_of(fdes, v) for v in cell_loads})
    if load_frames != [HANDLER] or wrapper_calls != [0x2e3fd4b] or init_calls or name_refs != [0x2f19531]:
        raise ValueError('census changed')
    samples = [0, 1, 1999, 2000, 2001, 3999, 4000, 123456, 10 ** 9, 2 ** 63 + 12345]
    model = {str(n): stride(n) for n in samples}
    if any(stride(n) != max(1, n // 2000) for n in samples):
        raise ValueError('stride model disagrees with N / 2000')

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'cell': {
            'cell': hex(CELL),
            'initializer': hex(INIT) + ' (R_X86_64_RELATIVE value word; no direct calls)',
            'state_dword_at_rest': '+0x270 = %d' % state,
            'layout': '+0x0 lock byte; +0x8..+0x268 observer; +0x268 N (initial 1)',
            'observer_ctor': 'slot %s -> %s, name %r, a = %r, selector 0' % (
                hex(CTOR_SLOT), hex(CTOR), NAME[1].decode(), a_value),
            'after_ctor': 'observer +0x0 = 1, +0x8 = 2.0, +0x1f8 = 6000',
        },
        'users': {
            'cell_slot': hex(CELL_SLOT) + ' (the only relocation into the cell)',
            'cell_slot_loads': [hex(v) for v in cell_loads],
            'functions': [hex(v) for v in load_frames],
            'wrapper_calls': [hex(v) for v in wrapper_calls],
            'value': 'f64 from 0x5c842e0 (edi = 1) then 0x5c84210 at 0x2e3fc63 / 0x2e3fca2',
            'wrapper_result': 'unused: 0x2e3fd51 tests bpl after the call',
        },
        'wrapper': {
            'fn': hex(WRAPPER),
            'stride': 'k = 1 if N < 2000 else N / 2000 (magic %s)' % hex(MAGIC),
            'stride_samples': model,
            'sample': 'slot %s -> %s: thread-local random value %% k == 0' % (hex(SAMPLE_SLOT), hex(SAMPLE)),
            'record': 'lock byte cmpxchg 0 -> 1; slot %s -> %s (observer, value, count = k)'
                      % (hex(RECORD_SLOT), hex(RECORD)),
            'rollover': 'if observer +0x10 == 1: clear it; N = observer +0x18; '
                        'N >= 2001 && calls < 200, or calls > 20000, only moves the store after the unlock',
        },
        'record_rollover': {
            'window_count_sum': '+0x78 (add at 0x1547852)',
            'window_calls': '+0x80 (inc at 0x1547877)',
            'outputs': 'observer +0x10 = 1, +0x18 = window +0x78, +0x20 = window +0x80 (0x1547bf2..0x1547bfe)',
        },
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print(f"cell_loads={len(result['users']['cell_slot_loads'])} wrapper_calls={len(result['users']['wrapper_calls'])}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
