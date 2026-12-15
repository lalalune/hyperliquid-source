#!/usr/bin/env python3
"""Bind the node #115 slow abci step wrapper 0x59ec200 (45th stage).

Continues the slow abci driver packets (open PRs #6018 and #6019). #6019 found
that the apply-block closure locks the slow runner and calls 0x59ec200 on the
engine value. This tool binds:

1. 0x59ec200 (one direct caller, 0x4fcae48) copies a 0x58-byte argument whose
   +0x50 word is the engine value, and calls the guard 0x56185e0;
2. 0x56185e0 sets a thread-local byte to 1, calls 0x5a04e40 (its only direct
   caller) and clears the byte;
3. 0x5a04e40 reads the box's scheduled freeze height (+0x10e8 tag, +0x10f0
   value) before it calls the layout-A step 0x5a07ec0, reads it again after,
   and returns a byte at result +0xf8 that is set when the Option changed;
4. 0x5a04e40 compares 32 bytes at r13+0x48 against a second 32-byte value;
   on a mismatch it saves state to /tmp/evm_db_bad_abci_digest and
   /tmp/abci_state_bad_abci_digest.rmp through 0x4e4a740 (edx = 1) and panics
   with 'computed abci digest at height=... does not match quorum value ...';
5. back in 0x59ec200: the visor_abci_state wrapper 0x5942b40 runs only when
   that byte is set; when the freeze tag is 1 and the freeze height equals
   the height (box +0x28), the height is written as a decimal string through
   the freeze path cell (slot 0x64ebc88) and the writer slot 0x64e09e8; a
   freeze height below the height panics with the exchange.rs:607:17
   assertion.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import direct_calls, fixed, read_va, relative_relocations, rip_target

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-slow-abci-step-wrapper-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

WRAPPER, GUARD, INNER, STEP_A = 0x59ec200, 0x56185e0, 0x5a04e40, 0x5a07ec0
VISOR_WRAPPER, SAVE, TLS_CLEAR = 0x5942b40, 0x4e4a740, 0x150bff0
FREEZE_SLOT, FREEZE_CELL, WRITER_SLOT, WRITER = 0x64ebc88, 0x64fdd00, 0x64e09e8, 0x15024a0
PANIC_SLOT, PANIC_FMT_SLOT = 0x64df730, 0x64df6b8
ASSERT_LOC = 0x64aa278

FIXED = {
    # 0x59ec200: engine value, guard result byte, visor values, freeze test
    0x59ec27f: '4c8b6950',              # mov r13, [rcx+0x50]           (engine value)
    0x59ec2b4: '498b8550040000',        # mov rax, [r13+0x450]          (box)
    0x59ec2bb: '488b5828',              # mov rbx, [rax+0x28]           (height)
    0x59ec2c7: '80bc24b803000000',      # cmp byte [rsp+0x3b8], 0       (result +0xf8)
    0x59ec2e1: 'f30f6f80e8100000',      # movdqu xmm0, [rax+0x10e8]     (freeze Option)
    0x59ec389: '83b8e810000001',        # cmp dword [rax+0x10e8], 1     (Some)
    0x59ec39e: '488b4828',              # mov rcx, [rax+0x28]
    0x59ec3a2: '483988f0100000',        # cmp [rax+0x10f0], rcx
    0x59ec3a9: '0f822c100000',          # jb 0x59ed3db                  (freeze < height -> panic)
    0x59ed3ec: 'be3e000000',            # mov esi, 62                   (assertion length)
    # 0x56185e0: thread-local guard
    0x56185f8: '6441c60701',            # mov byte fs:[r15], 1
    0x561863f: 'c60000',                # mov byte [rax], 0
    # 0x5a04e40: freeze Option before and after the step
    0x5a04ec3: '4c8b89e8100000',        # mov r9, [rcx+0x10e8]
    0x5a04eca: '4c8b91f0100000',        # mov r10, [rcx+0x10f0]
    0x5a05fd9: '8b91e8100000',          # mov edx, [rcx+0x10e8]
    0x5a05fe7: '85c2',                  # test edx, eax                 (both Some?)
    0x5a05ff3: '483b81f0100000',        # cmp rax, [rcx+0x10f0]
    0x5a05ffa: '0f95c2',                # setne dl                      (value changed)
    0x5a05fff: '09c2',                  # or edx, eax                   (either Some)
    0x5a060d4: '8890f8000000',          # mov [rax+0xf8], dl
    # 0x5a04e40: 32-byte digest compare and the mismatch save
    0x5a05d07: 'f3410f6f5548',          # movdqu xmm2, [r13+0x48]
    0x5a05d11: 'f3410f6f4558',          # movdqu xmm0, [r13+0x58]
    0x5a05d23: '3dffff0000',            # cmp eax, 0xffff               (all 32 bytes equal)
    0x5a06103: '48c78424e00000001b000000',  # len 27
    0x5a06135: '48c744242823000000',    # len 35
    0x5a0614b: 'ba01000000',            # mov edx, 1
}
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x59ec2a8, b'\xe8', 5, GUARD),
    (0x59ec380, b'\xe8', 5, VISOR_WRAPPER),
    (0x59ec3b5, b'\x4c\x8b\x35', 7, FREEZE_SLOT),
    (0x59ec4ef, b'\xff\x15', 6, WRITER_SLOT),
    (0x59ed3de, b'\x48\x8d\x3d', 7, 0x929b14),
    (0x59ed3e5, b'\x48\x8d\x15', 7, ASSERT_LOC),
    (0x59ed3f1, b'\xff\x15', 6, PANIC_SLOT),
    (0x5618630, b'\xe8', 5, INNER),
    (0x561863a, b'\xe8', 5, TLS_CLEAR),
    (0x5a05fc9, b'\xe8', 5, STEP_A),
    (0x5a05d28, b'\x0f\x85', 6, 0x5a060ec),
    (0x5a060f4, b'\x48\x8d\x05', 7, 0x93a5dd),
    (0x5a06129, b'\x48\x8d\x05', 7, 0x93a5f8),
    (0x5a06150, b'\xe8', 5, SAVE),
    (0x5a061ff, b'\x48\x8d\x3d', 7, 0x44c993),
    (0x5a06212, b'\xff\x15', 6, PANIC_FMT_SLOT),
)
RELOCATIONS = {FREEZE_SLOT: FREEZE_CELL, WRITER_SLOT: WRITER, ASSERT_LOC: 0x4318d3}
STRINGS = {
    0x929b14: b'assertion failed: freeze_height >= self.locus.context.height()',
    0x4318d3: b'l1/src/exchange/exchange.rs',
    0x93a5dd: b'/tmp/evm_db_bad_abci_digest',
    0x93a5f8: b'/tmp/abci_state_bad_abci_digest.rmp',
    0x44c993: b'\x1fcomputed abci digest at height=',
}
CALLERS = {WRAPPER: [0x4fcae48], GUARD: [0x54439ad, 0x59ec2a8], INNER: [0x5618630],
           STEP_A: [0x5a05fc9, 0x5a0901f], SAVE: [0x5a06150, 0x5a6deb8]}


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
    _exact_int(ASSERT_LOC, "assert loc", 1 << 512, -(1 << 512))
    _exact_dict(CALLERS, "callers")
    _exact_pinned(CALLERS, "callers")
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(FREEZE_CELL, "freeze cell", 1 << 512, -(1 << 512))
    _exact_int(FREEZE_SLOT, "freeze slot", 1 << 512, -(1 << 512))
    _exact_int(GUARD, "guard", 1 << 512, -(1 << 512))
    _exact_int(INNER, "inner", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_int(PANIC_FMT_SLOT, "panic fmt slot", 1 << 512, -(1 << 512))
    _exact_int(PANIC_SLOT, "panic slot", 1 << 512, -(1 << 512))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCATIONS, "relocations")
    _exact_pinned(RELOCATIONS, "relocations")
    _exact_path(ROOT, "root")
    _exact_int(SAVE, "save", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_int(STEP_A, "step a", 1 << 512, -(1 << 512))
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")
    _exact_int(TLS_CLEAR, "tls clear", 1 << 512, -(1 << 512))
    _exact_int(VISOR_WRAPPER, "visor wrapper", 1 << 512, -(1 << 512))
    _exact_int(WRAPPER, "wrapper", 1 << 512, -(1 << 512))
    _exact_int(WRITER, "writer", 1 << 512, -(1 << 512))
    _exact_int(WRITER_SLOT, "writer slot", 1 << 512, -(1 << 512))

def freeze_changed(old_tag, old_value, new_tag, new_value):
    """The byte stored at result +0xf8 (0x5a05fd9..0x5a060d4), as a model."""
    _exact_int(old_tag, "old_tag", 1 << 512, -(1 << 512))
    _exact_int(old_value, "old_value", 1 << 512, -(1 << 512))
    _exact_int(new_tag, "new_tag", 1 << 512, -(1 << 512))
    _exact_int(new_value, "new_value", 1 << 512, -(1 << 512))
    if new_tag & old_tag:
        return int(old_value != new_value)
    return int(bool(new_tag | old_tag))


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
    for va, expect in STRINGS.items():
        if read_va(data, va, len(expect)) != expect:
            raise ValueError(f'string at {va:#x} changed')
    line, col = struct.unpack('<II', read_va(data, ASSERT_LOC + 0x10, 8))
    if (line, col) != (607, 17):
        raise ValueError('assertion Location changed')
    for target, expect in CALLERS.items():
        if direct_calls(data, target) != expect:
            raise ValueError(f'direct callers of {target:#x} changed')
    starts = {f['start'] for f in fdes}
    if not {WRAPPER, GUARD, INNER, STEP_A} <= starts:
        raise ValueError('function starts changed')

    samples = {
        'None -> None': freeze_changed(0, 0, 0, 0),
        'None -> Some(h)': freeze_changed(0, 0, 1, 100),
        'Some(h) -> None': freeze_changed(1, 100, 0, 0),
        'Some(h) -> Some(h)': freeze_changed(1, 100, 1, 100),
        'Some(h) -> Some(h2)': freeze_changed(1, 100, 1, 200),
    }
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'callers': {hex(k): [hex(v) for v in vs] for k, vs in CALLERS.items()},
        'wrapper_0x59ec200': {
            'argument': '0x58-byte value copied from rdx; +0x50 is the engine value (r13); box = [r13+0x450]',
            'guard_call': hex(0x59ec2a8) + ' -> 0x56185e0 with the first 0x28 bytes and +0x20',
            'visor_write': 'only when result byte +0xf8 (rsp+0x3b8) != 0; then 0x5942b40 (visor_abci_state)',
            'freeze_file': 'box +0x10e8 == 1 and +0x10f0 == height (+0x28): decimal height via slot %s (cell %s) '
                           'and writer slot %s (%s)' % (hex(FREEZE_SLOT), hex(FREEZE_CELL), hex(WRITER_SLOT), hex(WRITER)),
            'freeze_below_height': 'jb 0x59ed3db -> panic %r at l1/src/exchange/exchange.rs:607:17'
                                   % STRINGS[0x929b14].decode(),
        },
        'guard_0x56185e0': 'thread-local byte set to 1, call 0x5a04e40 (0x5618630), byte cleared via 0x150bff0',
        'inner_0x5a04e40': {
            'freeze_before': 'r9/r10 <- box +0x10e8/+0x10f0 at 0x5a04ec3, kept at rsp+0x1f0/+0x1e8',
            'step': hex(0x5a05fc9) + ' call 0x5a07ec0 (layout A)',
            'freeze_changed_byte': 'result +0xf8 (0x5a060d4)',
            'freeze_changed_samples': samples,
            'digest_compare': '32 bytes at r13+0x48..+0x68 vs [rax..+0x20]; all equal -> continue (0x5a05d23)',
            'digest_mismatch': 'jne 0x5a060ec: paths %s (27) and %s (35), save via 0x4e4a740 edx=1, '
                               'panic_fmt %r...' % (STRINGS[0x93a5dd].decode(), STRINGS[0x93a5f8].decode(),
                                                    STRINGS[0x44c993][1:].decode()),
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
    print('step call %s, freeze byte %s' % (result['inner_0x5a04e40']['step'], result['inner_0x5a04e40']['freeze_changed_byte']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
