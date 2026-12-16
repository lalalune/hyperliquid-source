#!/usr/bin/env python3
"""Bind the node #115 third abci step 0x2d25620 (sixty-eighth stage).

#6040 found four callers of the l1-hash helper 0x452aab0 besides the two
engine steps; three load node/src/gossip_config.rs and are left alone. The
fourth, 0x2d25620, loads the freeze assertion and both snapshot labels.
This tool binds:

1. its opening: the same instruction bytes as the layout-A step 0x5a07ec0
   (engine value +0x450 box, height +0x28, the % 10000 test, freeze height
   at box +0x10e8/+0x10f0), so it uses layout A (#6006);
2. how it is reached: two direct calls, from 0x2d23610 (a wrapper that
   loads 'new abci digests reached quorum' and the #6023 digest panic) and
   from 0x2d275d0; both of those are reached only from the task poll
   0x2b1df60, whose only reference is relocation 0x6449fb0 and which loads
   'non-validator abci state not caught up yet', 'using initial abci state
   from non-validator' and 'client block recver ended before valid block';
3. its own digest step 0x2bb37c0 (one call, rdx = engine value +0x330,
   rcx = +0x20), byte-equal to the A digest step 0x548dad0 except for call
   targets, same-target RIP displacements and a duplicated
   l1/src/abci/abci_hash.rs:28:37 Location;
4. its snapshot label ('freeze' 6 / 'periodic' 8 on sil, gated by bl), its
   linked-abci-state twin call 0x22ed1f0, its l1-hash call (edx = 1) and its
   periodic folder path (hour >= 2, '{}/data/{}' with the periodic slice);
5. a call census: all 45 direct calls to 0x2666c80 sit in this step, and it
   makes no direct call to 0x548dad0, 0x5a046f0 or 0x5942b40.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses; ends are exclusive.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import direct_calls, read_va, relative_relocations, rip_target

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-third-step-caller-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

STEP, A_STEP = 0x2d25620, 0x5a07ec0
WRAPPER, SHIM, OUTER, POLL = 0x2d23610, 0x2d275d0, 0x2774590, 0x2b1df60
POLL_RELOC = 0x6449fb0
DIGEST, A_DIGEST, DIGEST_SIZE = 0x2bb37c0, 0x548dad0, 0x203
LINKED, L1_HELPER, SLOT_BUILDER = 0x22ed1f0, 0x452aab0, 0x2666c80
OPENING = (0x2d25637, 0x5a07ed7, 0x3c)

FIXED = {
    0x2d256ff: '498d9530030000',        # lea rdx, [r13+0x330]        (abci_hashes writer)
    0x2d25706: '498d4d20',              # lea rcx, [r13+0x20]         (observer)
    0x2d262ac: '84db',                  # test bl, bl                 (snapshot gate)
    0x2d262c2: '488d0c4506000000',      # lea rcx, [rax*2+6]          (label length 6 / 8)
    0x2d262d8: '4084f6',                # test sil, sil               (freeze?)
    0x2d262db: '480f45d0',              # cmovne rdx, rax
    0x2d2638c: 'ba01000000',            # mov edx, 1                  (blocking helper mode)
    0x2d263a8: '3c02',                  # cmp al, 2                   (hour >= 2)
}
CALLS = {                               # e8 site -> target
    0x2d25712: DIGEST,
    0x2d262ea: LINKED,
    0x2d26391: L1_HELPER,
    0x2d24ed9: STEP,                    # in WRAPPER
    0x2d2766f: STEP,                    # in SHIM
    0x27745e0: WRAPPER,                 # in OUTER
    0x2b1e3ee: OUTER,                   # in POLL
    0x2b1e1f8: SHIM,                    # in POLL
}
REFERENCES = (                          # (va, prefix, length, target)
    (0x2d262ca, b'\x48\x8d\x05', 7, 0x616bb1),   # 'freeze'
    (0x2d262d1, b'\x48\x8d\x15', 7, 0x458f30),   # 'periodic'
    (0x2d263a2, b'\xff\x15', 6, 0x64e0f58),      # hour of day
    (0x2d263d7, b'\x48\x8d\x05', 7, 0x646e9f0),  # periodic slice (#5970)
    (0x2d263ef, b'\x48\x8d\x35', 7, 0x448b77),   # '{}/data/{}'
    (0x2d26226, b'\x48\x8d\x3d', 7, 0x5eadd9),   # freeze assertion
    (0x2d2471e, b'\x48\x8d\x05', 7, 0x616be3),       # wrapper: quorum message
    (0x2d2511b, b'\x48\x8d\x3d', 7, 0x44c993),       # wrapper: digest panic (#6023)
    (0x2b1e879, b'\x48\x8d\x05', 7, 0x606039),
    (0x2b1eb71, b'\x48\x8d\x05', 7, 0x606063),
    (0x2b1efbf, b'\x48\x8d\x3d', 7, 0x60608e),
)
STRINGS = {
    0x616bb1: b'freeze',
    0x458f30: b'periodic',
    0x5eadd9: b'assertion failed: freeze_height >= self.locus.co',
    0x616be3: b'new abci digests reached quorum',
    0x606039: b'non-validator abci state not caught up yet',
    0x606063: b'using initial abci state from non-validator',
    0x60608e: b'client block recver ended before valid block',
}
NOT_CALLED = (A_DIGEST, 0x5a046f0, 0x5942b40)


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
    _exact_int(A_DIGEST, "a digest", 1 << 512, -(1 << 512))
    _exact_int(A_STEP, "a step", 1 << 512, -(1 << 512))
    _exact_dict(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_int(DIGEST, "digest", 1 << 512, -(1 << 512))
    _exact_int(DIGEST_SIZE, "digest size", 1 << 512, -(1 << 512))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(L1_HELPER, "l1 helper", 1 << 512, -(1 << 512))
    _exact_int(LINKED, "linked", 1 << 512, -(1 << 512))
    _exact_tuple(NOT_CALLED, "not called")
    _exact_pinned(NOT_CALLED, "not called")
    _exact_tuple(OPENING, "opening")
    _exact_pinned(OPENING, "opening")
    _exact_int(OUTER, "outer", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_int(POLL, "poll", 1 << 512, -(1 << 512))
    _exact_int(POLL_RELOC, "poll reloc", 1 << 512, -(1 << 512))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_int(SHIM, "shim", 1 << 512, -(1 << 512))
    _exact_int(SLOT_BUILDER, "slot builder", 1 << 512, -(1 << 512))
    _exact_int(STEP, "step", 1 << 512, -(1 << 512))
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")
    _exact_int(WRAPPER, "wrapper", 1 << 512, -(1 << 512))

def fixed(data, va, expect):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(expect, "expect")
    if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
        raise ValueError(f'instruction at {va:#x} changed')


def call_target(data, va):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    raw = read_va(data, va, 5)
    if raw[0] != 0xe8:
        raise ValueError(f'no direct call at {va:#x}')
    return va + 5 + struct.unpack_from('<i', raw, 1)[0]


def extent(fdes, va):
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    hits = [f for f in fdes if f['start'] <= va < f['end']]
    if len(hits) != 1:
        raise ValueError(f'{va:#x} is not in exactly one FDE')
    return hits[0]['start'], hits[0]['end']


def location(data, rel, va):
    _exact_image_data(data, "data")
    _exact_dict(rel, "rel")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    ptr = rel.get(va)
    if ptr is None:
        return None
    length, line, col = struct.unpack('<QII', read_va(data, va + 8, 16))
    return read_va(data, ptr, length), line, col


def twin_diff(data, rel, a, b, size):
    """Classify every differing byte of two same-size bodies."""
    _exact_image_data(data, "data")
    _exact_dict(rel, "rel")
    _exact_int(a, "a", 1 << 512, -(1 << 512))
    _exact_int(b, "b", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    x, y = read_va(data, a, size), read_va(data, b, size)
    covered = set()
    for k in range(size - 4):
        if x[k] == 0xe8 and y[k] == 0xe8:
            covered.update(range(k + 1, k + 5))
    rest = [i for i in range(size) if x[i] != y[i] and i not in covered]
    windows, same_target, same_location = [], 0, 0
    for i in rest:
        if windows and i <= windows[-1] + 3:
            continue
        windows.append(i)
    for s in windows:
        ta = a + s + 4 + struct.unpack_from('<i', x, s)[0]
        tb = b + s + 4 + struct.unpack_from('<i', y, s)[0]
        if ta == tb:
            same_target += 1
        elif location(data, rel, ta) is not None and location(data, rel, ta) == location(data, rel, tb):
            same_location += 1
        else:
            raise ValueError(f'twin byte {s:#x} differs beyond call/RIP/Location')
    return {'differing_bytes': sum(x[i] != y[i] for i in range(size)),
            'call_rel32_bytes': sum(1 for i in range(size) if x[i] != y[i] and i in covered),
            'rip_same_target_windows': same_target, 'same_location_windows': same_location}


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    rel = relative_relocations(data)
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for site, target in CALLS.items():
        if call_target(data, site) != target:
            raise ValueError(f'call at {site:#x} changed')
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    for va, text_ in STRINGS.items():
        if read_va(data, va, len(text_)) != text_:
            raise ValueError(f'string at {va:#x} changed')
    a, b, n = OPENING
    if read_va(data, a, n) != read_va(data, b, n):
        raise ValueError('opening no longer matches the layout-A step')

    step = extent(fdes, STEP)
    if step[0] != STEP:
        raise ValueError('step FDE changed')
    callers = {
        'step': direct_calls(data, STEP),
        'wrapper': direct_calls(data, WRAPPER),
        'shim': direct_calls(data, SHIM),
        'outer': direct_calls(data, OUTER),
        'poll': direct_calls(data, POLL),
    }
    expect = {'step': [0x2d24ed9, 0x2d2766f], 'wrapper': [0x27745e0], 'shim': [0x2b1e1f8],
              'outer': [0x2b1e3ee], 'poll': []}
    if callers != expect:
        raise ValueError('caller census changed')
    for site, owner in ((0x2d24ed9, WRAPPER), (0x2d2766f, SHIM), (0x27745e0, OUTER),
                        (0x2b1e3ee, POLL), (0x2b1e1f8, POLL)):
        if extent(fdes, site)[0] != owner:
            raise ValueError(f'site {site:#x} moved')
    poll_relocs = sorted(k for k, v in rel.items() if v == POLL)
    if poll_relocs != [POLL_RELOC]:
        raise ValueError('poll references changed')

    builder_calls = direct_calls(data, SLOT_BUILDER)
    if len(builder_calls) != 45 or not all(step[0] <= v < step[1] for v in builder_calls):
        raise ValueError('slot builder census changed')
    for target in NOT_CALLED:
        if any(step[0] <= v < step[1] for v in direct_calls(data, target)):
            raise ValueError(f'step now calls {target:#x}')
    if direct_calls(data, DIGEST) != [0x2d25712]:
        raise ValueError('digest twin callers changed')
    d_ext, a_ext = extent(fdes, DIGEST), extent(fdes, A_DIGEST)
    if d_ext[1] - d_ext[0] != DIGEST_SIZE or a_ext[1] - a_ext[0] != DIGEST_SIZE:
        raise ValueError('digest step sizes changed')
    twin = twin_diff(data, rel, DIGEST, A_DIGEST, DIGEST_SIZE)
    linked_callers = direct_calls(data, LINKED)
    if len(linked_callers) != 3:
        raise ValueError('linked twin callers changed')
    loc = location(data, rel, 0x644d5c0)

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'step': {'fde': [hex(v) for v in step],
                 'opening_equal_to_layout_A_step': '%s..+%#x == %s..+%#x' % (hex(a), n, hex(b), n),
                 'box': 'engine value +0x450; height +0x28; freeze height +0x10e8/+0x10f0 (layout A)'},
        'reached_from': {
            'direct_callers': [hex(v) for v in callers['step']],
            'wrapper': hex(WRAPPER) + " (loads 'new abci digests reached quorum' and the #6023 digest panic)",
            'shim': hex(SHIM),
            'wrapper_caller': hex(OUTER) + ' <- ' + hex(0x2b1e3ee),
            'poll': hex(POLL) + ' (only reference: relocation %s)' % hex(POLL_RELOC),
            'poll_strings': [STRINGS[v].decode() for v in (0x606039, 0x606063, 0x60608e)],
        },
        'digest_step_twin': {'fn': hex(DIGEST), 'call': hex(0x2d25712),
                             'args': 'rdx = engine value +0x330, rcx = engine value +0x20',
                             'equal_to': hex(A_DIGEST), 'size': hex(DIGEST_SIZE), **twin,
                             'location': '%s:%d:%d' % (loc[0].decode(), loc[1], loc[2])},
        'snapshot': {'gate': hex(0x2d262ac) + ' test bl, bl',
                     'label': "'freeze' (6) when sil != 0, else 'periodic' (8)",
                     'linked_abci_state_twin': hex(LINKED) + ' (%d direct calls)' % len(linked_callers),
                     'l1_hash_call': hex(0x2d26391) + ' -> ' + hex(L1_HELPER) + ' with edx = 1',
                     'periodic_path': "hour >= 2 (slot 0x64e0f58), '{}/data/{}' with slice 0x646e9f0"},
        'census': {'slot_builder_0x2666c80_calls_in_step': len(builder_calls),
                   'no_direct_calls_to': [hex(v) for v in NOT_CALLED]},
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
    print(f"callers={len(result['reached_from']['direct_callers'])} "
          f"builder_calls={result['census']['slot_builder_0x2666c80_calls_in_step']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
