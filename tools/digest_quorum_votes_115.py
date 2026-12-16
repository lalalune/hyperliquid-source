#!/usr/bin/env python3
"""Bind how node #115 resolves the digest quorum store's per-height votes (63rd stage).

Continues the digest quorum store packets (open PRs #6048, #6049). #6049 found
that the entry builder 0x53779c0 reads a per-height value in store +0x18
(0x50-byte elements: inner map, byte +0x20, 32-byte key +0x21) and returns
None while byte +0x20 is non-zero. This tool binds who clears that byte:

1. 0x5374b70 is called once, by the store insert 0x5afa5d0 (0x5afa5f4). It
   walks store +0x18, skips values whose byte +0x20 is 0, and for each
   remaining value walks the inner map (0x60-byte entries: 32-byte key at
   +0x0, a collection of 0x68-byte items at +0x20);
2. per inner entry it collects the items (0x53485b0) and calls 0x36c7f70
   with the insert's third argument, that argument's +0x58 value, and the
   collected set; a false result moves on to the next inner entry;
3. 0x36c7f70 looks its second argument up in the map at its first argument;
   when absent it emits error tag 0x9b and returns false; otherwise it
   returns 0x422e0f0(..., vtable 0x6468cb0);
4. 0x422e0f0 sums u64 +0x20 over 0x28-byte items into r12, takes (tag, S)
   from 0x4351520 (which adds looked-up u64 weights, returning tag 1 or 0
   on overflow), and returns tag == 1 && 2*r12 < 3*S as a 128-bit compare;
5. a second gate: when f64 store +0x38 is not 0 the value must satisfy
   count > len * store+0x38 (both u64 converted to f64); store +0x38 == 0
   passes;
6. on both gates the walker writes byte +0x20 = 0 and copies the inner
   entry's 32-byte key to value +0x21..+0x41.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import bisect
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import SHA256, fixed, render, rip_target, text

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-digest-quorum-votes-115'

INSERT, WALKER, STAKE_CHECK, PREDICATE, VOTER_SUM = 0x5afa5d0, 0x5374b70, 0x36c7f70, 0x422e0f0, 0x4351520
PREDICATE_VTABLE = 0x6468cb0

FIXED = {
    # insert -> walker
    0x5afa5f4: 'e877a587ff',            # call 0x5374b70
    # walker: store +0x18 map, +0x58 key, f64 store +0x38
    0x5374bb0: '488b4618',              # mov rax, [rsi+0x18]
    0x5374c9c: '498b4758',              # mov rax, [r15+0x58]
    0x5374ca8: 'f20f104638',            # movsd xmm0, [rsi+0x38]
    0x5374d59: '807a2000',              # cmp byte [rdx+0x20], 0  (pending flag)
    0x5374d5d: '74e1',                  # je next value (resolved)
    0x5374dcc: '4c8d0476',              # lea r8, [rsi+rsi*2]     (0x60 stride, *3<<5)
    0x5374eba: '488d4560',              # lea rax, [rbp+0x60]     (next inner entry)
    0x5374ec6: '488d4520',              # lea rax, [rbp+0x20]     (inner item collection)
    0x5374f71: '486bf968',              # imul rdi, rcx, 0x68     (item stride)
    0x5374fca: '4c89ff',                # mov rdi, r15
    0x5374fd5: '4c89ea',                # mov rdx, r13            (collected set)
    0x5374fe8: '4584f6',                # test r14b, r14b
    0x5374feb: '0f846ffeffff',          # je next inner entry
    # second gate
    0x53750ef: '660f57c9',              # xorpd xmm1, xmm1
    0x53750f3: '660f2ec1',              # ucomisd xmm0, xmm1     (store +0x38 == 0?)
    0x53750f7: 'b301',                  # mov bl, 1
    0x53754f3: 'f20f599424c0000000',    # mulsd xmm2, [rsp+0xc0]
    0x53754fc: '660f2eca',              # ucomisd xmm1, xmm2
    0x5375500: '0f97c3',                # seta bl
    0x5375558: '84db',                  # test bl, bl
    0x537555f: '0f84fbf8ffff',          # je next inner entry
    # resolution
    0x5375588: 'c6402000',              # mov byte [rax+0x20], 0
    0x5375596: '0f114021',              # movups [rax+0x21], xmm0
    0x537559a: '0f114831',              # movups [rax+0x31], xmm1
    # stake check
    0x36c80a3: '66c74424209b00',        # mov word [rsp+0x20], 0x9b
    0x36c80b4: '31c0',                  # xor eax, eax
    # predicate
    0x422e160: '4c036120',              # add r12, [rcx+0x20]
    0x422e221: '4c0322',                # add r12, [rdx]
    0x422e23d: '4983fe01',              # cmp r14, 1
    0x422e241: '7520',                  # jne -> false
    0x422e243: '4c89e1',                # mov rcx, r12
    0x422e246: '48c1e93f',              # shr rcx, 63
    0x422e24a: '4d01e4',                # add r12, r12            (2 * sum)
    0x422e24d: 'ba03000000',            # mov edx, 3
    0x422e252: '4889d8',                # mov rax, rbx
    0x422e255: '48f7e2',                # mul rdx                 (3 * S, 128-bit)
    0x422e258: '4939c4',                # cmp r12, rax
    0x422e25b: '4819d1',                # sbb rcx, rdx
    0x422e25e: '0f92c0',                # setb al
    # voter sum
    0x4351564: '4d033c24',              # add r15, [r12]
    0x435156d: '0f823b010000',          # jb -> overflow (tag 0)
    0x43516a7: 'b801000000',            # mov eax, 1
    0x43516ae: '31c0',                  # xor eax, eax
    0x43516b0: '4c89fa',                # mov rdx, r15
}
CALLS = (
    (0x5374d48, 0x4e18e60),             # next store value
    (0x5374fc5, 0x53485b0),             # collect items
    (0x5374fd8, STAKE_CHECK),
    (0x36c80af, 0x36dae30),             # error 0x9b
    (0x36c82e4, PREDICATE),
    (0x422e100, VOTER_SUM),
)
REFERENCES = ((0x36c82d0, b'\x48\x8d\x15', 7, PREDICATE_VTABLE),)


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
    _exact_tuple(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(INSERT, "insert", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_int(PREDICATE, "predicate", 1 << 512, -(1 << 512))
    _exact_int(PREDICATE_VTABLE, "predicate vtable", 1 << 512, -(1 << 512))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_int(STAKE_CHECK, "stake check", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_int(VOTER_SUM, "voter sum", 1 << 512, -(1 << 512))
    _exact_int(WALKER, "walker", 1 << 512, -(1 << 512))

def call_sites(data, wanted):
    """One pass over .text: every E8 rel32 call whose target is in `wanted`."""
    _exact_image_data(data, "data")
    if type(wanted) not in (list, tuple, set, frozenset):
        raise ValueError("wanted must be an exact container")
    base, code = text(data)
    out = {t: [] for t in wanted}
    pos = code.find(b'\xe8')
    lo, hi = min(wanted), max(wanted)
    while pos != -1 and pos + 5 <= len(code):
        target = base + pos + 5 + struct.unpack_from('<i', code, pos + 1)[0]
        if lo <= target <= hi and target in out:
            out[target].append(base + pos)
        pos = code.find(b'\xe8', pos + 1)
    return out


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, target in CALLS:
        if rip_target(data, va, b'\xe8', 5) != target:
            raise ValueError(f'call at {va:#x} changed')
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')

    targets = {'walker': WALKER, 'stake_check': STAKE_CHECK, 'predicate': PREDICATE, 'voter_sum': VOTER_SUM}
    found = call_sites(data, set(targets.values()))
    starts = sorted(f['start'] for f in fdes)
    ends = {f['start']: f['end'] for f in fdes}

    def frame_of(va):
        i = bisect.bisect_right(starts, va) - 1
        if i < 0 or not starts[i] <= va < ends[starts[i]]:
            raise ValueError(f'{va:#x} has no FDE')
        return starts[i]

    census = {}
    for name, target in targets.items():
        sites = found[target]
        census[name] = {'fn': hex(target), 'direct_calls': [hex(v) for v in sites],
                        'callers': sorted({hex(frame_of(v)) for v in sites})}
    if census['walker']['direct_calls'] != ['0x5afa5f4'] or census['predicate']['direct_calls'] != ['0x36c82e4'] \
            or census['voter_sum']['direct_calls'] != ['0x422e100']:
        raise ValueError('call census changed')
    extents = {hex(f): hex(ends[frame_of(f)]) for f in (WALKER, STAKE_CHECK, PREDICATE, VOTER_SUM)}

    def predicate(total_items, voter_sum, tag=1):
        return tag == 1 and 2 * total_items < 3 * voter_sum

    samples = {'sum=3,S=2': predicate(3, 2), 'sum=3,S=3': predicate(3, 3),
               'sum=300,S=201': predicate(300, 201), 'sum=300,S=200': predicate(300, 200),
               'tag=0': predicate(1, 10, tag=0), 'sum=2**63,S=2**63': predicate(2 ** 63, 2 ** 63)}

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'census': census,
        'fde_ends': extents,
        'walker': {
            'store_map': 'store +0x18 (0x50-byte values), walked via 0x4e18e60',
            'skip': hex(0x5374d59) + ' cmp byte [value+0x20], 0; je next value',
            'inner_entry': '0x60 bytes: 32-byte key +0x0, item collection +0x20 (0x68-byte items)',
            'check_args': 'rdi = insert arg 3 (r15), rsi = [r15+0x58], rdx = collected set',
            'resolve': hex(0x5375588) + ' value +0x20 = 0; ' + hex(0x5375596) + '/' + hex(0x537559a)
                       + ' value +0x21..+0x41 = inner key',
        },
        'stake_check': {
            'absent': 'error tag 0x9b via 0x36dae30, returns 0',
            'present': 'returns 0x422e0f0(..., vtable %s)' % hex(PREDICATE_VTABLE),
        },
        'predicate': {
            'formula': 'tag == 1 and 2*sum(item+0x20 over 0x28-byte items) < 3*S, 128-bit unsigned',
            'S': '0x4351520 second return (u64 sum of looked-up weights; tag 0 on overflow)',
            'samples': samples,
        },
        'second_gate': 'store +0x38 f64; 0 passes; else count > len * store+0x38 (u64 -> f64) at '
                       + hex(0x53754fc),
        'gates_changed': False,
    }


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
    print('stake_check callers=%d' % len(result['census']['stake_check']['direct_calls']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
