#!/usr/bin/env python3
"""Bind the node #115 l1 hash inside the two abci steps (58th stage).

Stage 57 (#6039) found l1 = BLAKE3(BLAKE3(bytes) || digest32) in 0x457cf60,
reached only through 0x452aab0, with seven call sites. This tool binds the
two step sites (layout A 0x5a07ec0, layout B 0x5a08720, #6006):

1. condition: the digest step runs when bpl is set or height % box +0x39c8
   (A) is 0; the l1 hash runs only when bpl is set (je at 0x5a07fed / B
   0x5a0884d skips it);
2. bytes: 0x5485a60 (A) / 0x5485f80 (B, #5999) is called with the label
   'freeze' (6 bytes, 0x93a687) when r13b is set, else 'periodic' (8 bytes,
   0x458f30). 0x5485a60 builds the hyperliquid_data/abci_state path
   (0x5942870, name 0x929ae3), runs the blocking serialiser 0x4e49960
   (edx = 1) -> 0x4e35e90 -> closure 0x4e4af80 -> 0x5480950 with config
   0x01000400, and returns that 0x38-byte result unchanged; the step passes
   result +0x8 / +0x10 (Vec ptr, len) as the l1 bytes. The B closure
   0x4e4b3f0 calls 0x5481900 with the same config;
3. record: {ptr, len, &digest (rsp+0x80, copied from the digest step's
   output at rsp+0x130), &height (rsp+0x40 = r15)}, edx = 1;
4. after: both steps call 0x5a046f0(engine value +0x3e0, height, &l1).
   0x5a046f0 has the same entry shape as the digest-map insert 0x5a03fa0
   (#6023): it trims once the map holds 0x33 entries. 0x5a046f0 and
   0x5a03fa0 each have exactly two direct calls.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import direct_calls, fixed, frame, read_va, relative_relocations, rip_target

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-step-l1-hash-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

HELPER = 0x452aab0
STEP_A, STEP_B = 0x5a07ec0, 0x5a08720
STATE_A, STATE_B = 0x5485a60, 0x5485f80
L1_MAP_INSERT, DIGEST_MAP_INSERT = 0x5a046f0, 0x5a03fa0
SERIALISE_A, SERIALISE_B = 0x5480950, 0x5481900
LABELS = {0x93a687: b'freeze', 0x458f30: b'periodic', 0x929ae3: b'abci_state'}
GOSSIP_LOCATION = (0x449029, b'node/src/gossip_config.rs')
FREEZE_ASSERT = (0x5eadd9, b'assertion failed: freeze_height >= ')

FIXED = {
    # A step: digest condition, l1 gate, label, record
    0x5a07f80: '4084ed',                # test bpl, bpl
    0x5a07f83: '7536',                  # jne -> digest step
    0x5a07f85: '488b8ec8390000',        # mov rcx, [rsi+0x39c8]   (divisor)
    0x5a07fea: '4084ed',                # test bpl, bpl
    0x5a07fed: '0f845e030000',          # je 0x5a08351            (skip l1)
    0x5a07ffb: '488d0c4506000000',      # lea rcx, [rax*2+6]      (label len 6|8)
    0x5a08011: '4584ed',                # test r13b, r13b
    0x5a08014: '480f45d0',              # cmovne rdx, rax         (freeze)
    0x5a08018: '4889e7',                # mov rdi, rsp
    0x5a08077: '4c897c2440',            # mov [rsp+0x40], r15     (height)
    0x5a08081: '48890424',              # record +0x0 = ret+0x8   (ptr)
    0x5a0808d: '4889542408',            # record +0x8 = ret+0x10  (len)
    0x5a08092: '488dac2480000000',      # lea rbp, [rsp+0x80]     (digest copy)
    0x5a0809a: '48896c2410',            # record +0x10 = &digest
    0x5a0809f: '488d442440',            # lea rax, [rsp+0x40]
    0x5a080a4: '4889442418',            # record +0x18 = &height
    0x5a080a9: '488dbc2480010000',      # lea rdi, [rsp+0x180]    (l1 out)
    0x5a080b1: '4889e6',                # mov rsi, rsp
    0x5a080b4: 'ba01000000',            # mov edx, 1
    0x5a08255: '498dbee0030000',        # lea rdi, [r14+0x3e0]    (l1 map)
    0x5a0825c: '488d942480010000',      # lea rdx, [rsp+0x180]
    0x5a08264: '4c89fe',                # mov rsi, r15
    # B step: same gate and destination
    0x5a0884a: '4084ed',
    0x5a0884d: '0f845e030000',
    0x5a08874: '480f45d0',
    0x5a08909: '488dbc2480010000',
    0x5a08911: '4889e6',
    0x5a08914: 'ba01000000',
    0x5a08ab5: '498dbee0030000',
    0x5a08abc: '488d942480010000',
    0x5a08ac4: '4c89fe',
    # 0x5485a60: blocking serialise with edx = 1, result +0x8 returned
    0x5485b26: 'ba01000000',
    0x5485d82: '488b442448',            # mov rax, [rsp+0x48]
    0x5485d87: '49894708',              # mov [r15+0x8], rax
    # serialise closures: same config
    0x4e4aff1: 'c744241800040001',      # mov dword [rsp+0x18], 0x01000400
    0x4e4b461: 'c744241800040001',
    # l1 map insert trims at 0x33 like the digest map insert
    0x5a04711: '4883fa33',
    0x5a03fc1: '4883fa33',
}
REFERENCES = (
    (0x5a07fce, b'\xe8', 5, 0x548dad0),            # A digest step
    (0x5a07fe5, b'\xe8', 5, DIGEST_MAP_INSERT),
    (0x5a08003, b'\x48\x8d\x05', 7, 0x93a687),     # 'freeze'
    (0x5a0800a, b'\x48\x8d\x15', 7, 0x458f30),     # 'periodic'
    (0x5a0801e, b'\xe8', 5, STATE_A),
    (0x5a080b9, b'\xe8', 5, HELPER),
    (0x5a08267, b'\xe8', 5, L1_MAP_INSERT),
    (0x5a0882e, b'\xe8', 5, 0x548d8c0),            # B digest step
    (0x5a08845, b'\xe8', 5, DIGEST_MAP_INSERT),
    (0x5a08863, b'\x48\x8d\x05', 7, 0x93a687),
    (0x5a0886a, b'\x48\x8d\x15', 7, 0x458f30),
    (0x5a0887e, b'\xe8', 5, STATE_B),
    (0x5a08919, b'\xe8', 5, HELPER),
    (0x5a08ac7, b'\xe8', 5, L1_MAP_INSERT),
    (0x5485ace, b'\x48\x8d\x35', 7, 0x64aa220),    # &str 'abci_state'
    (0x5485ae0, b'\xe8', 5, 0x5942870),            # hyperliquid_data path
    (0x5485b2b, b'\xe8', 5, 0x4e49960),            # blocking serialise
    (0x4e499f9, b'\xe8', 5, 0x4e35e90),
    (0x4e35f6d, b'\xe8', 5, 0x4e4af80),
    (0x4e4b010, b'\xe8', 5, SERIALISE_A),
    (0x4e4b480, b'\xe8', 5, SERIALISE_B),
)
OTHER_SITES = {
    # site: (enclosing FDE start, evidence loaded nearby)
    0x2ad8dc1: (0x2ad7140, 'gossip'),
    0x2cae5c8: (0x2cad9b0, 'gossip'),
    0x2d26391: (0x2d25620, 'freeze'),
    0x5a6812a: (0x5a64aa0, 'gossip'),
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
    _exact_int(DIGEST_MAP_INSERT, "digest map insert", 1 << 512, -(1 << 512))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_tuple(FREEZE_ASSERT, "freeze assert")
    _exact_pinned(FREEZE_ASSERT, "freeze assert")
    _exact_tuple(GOSSIP_LOCATION, "gossip location")
    _exact_pinned(GOSSIP_LOCATION, "gossip location")
    _exact_int(HELPER, "helper", 1 << 512, -(1 << 512))
    _exact_int(L1_MAP_INSERT, "l1 map insert", 1 << 512, -(1 << 512))
    _exact_dict(LABELS, "labels")
    _exact_pinned(LABELS, "labels")
    _exact_dict(OTHER_SITES, "other sites")
    _exact_pinned(OTHER_SITES, "other sites")
    _exact_path(PACKET, "packet")
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_int(SERIALISE_A, "serialise a", 1 << 512, -(1 << 512))
    _exact_int(SERIALISE_B, "serialise b", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_int(STATE_A, "state a", 1 << 512, -(1 << 512))
    _exact_int(STATE_B, "state b", 1 << 512, -(1 << 512))
    _exact_int(STEP_A, "step a", 1 << 512, -(1 << 512))
    _exact_int(STEP_B, "step b", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")

def rip_loads(data, fdes, start, target):
    """RIP-relative lea/mov loads of target inside the FDE that starts at start."""
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    from freeze_snapshot_115 import text
    import re
    import struct
    base, code = text(data)
    hits = []
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', code):
        i = m.start()
        va = base + i
        if i + 7 <= len(code) and va + 7 + struct.unpack_from('<i', code, i + 3)[0] == target:
            try:
                if frame(fdes, va) == start:
                    hits.append(va)
            except ValueError:
                pass
    return hits


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    for va, text_ in LABELS.items():
        if read_va(data, va, len(text_)) != text_:
            raise ValueError(f'string at {va:#x} changed')
    if relative_relocations(data).get(0x64aa220) != 0x929ae3:
        raise ValueError('abci_state name relocation changed')
    for va, text_ in (GOSSIP_LOCATION, FREEZE_ASSERT):
        if read_va(data, va, len(text_)) != text_:
            raise ValueError(f'string at {va:#x} changed')
    for va, start in ((0x5a080b9, STEP_A), (0x5a08919, STEP_B), (0x5485b2b, STATE_A)):
        if frame(fdes, va) != start:
            raise ValueError(f'enclosing function of {va:#x} changed')
    inserts = {hex(f): [hex(v) for v in direct_calls(data, f)] for f in (L1_MAP_INSERT, DIGEST_MAP_INSERT)}
    if inserts != {hex(L1_MAP_INSERT): ['0x5a08267', '0x5a08ac7'],
                   hex(DIGEST_MAP_INSERT): ['0x5a07fe5', '0x5a08845']}:
        raise ValueError('map insert census changed')
    if [hex(v) for v in direct_calls(data, STATE_A)] != ['0x5a0801e']:
        raise ValueError('0x5485a60 call census changed')
    others = []
    for site, (start, kind) in OTHER_SITES.items():
        if frame(fdes, site) != start:
            raise ValueError(f'enclosing function of {site:#x} changed')
        target = GOSSIP_LOCATION[0] if kind == 'gossip' else FREEZE_ASSERT[0]
        loads = rip_loads(data, fdes, start, target)
        if not loads:
            raise ValueError(f'{kind} evidence missing in {start:#x}')
        others.append({'site': hex(site), 'function': hex(start), 'evidence': kind,
                       'loads': [hex(v) for v in loads],
                       'stopped': 'networking boundary' if kind == 'gossip' else 'not traced'})
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'condition': {
            'digest': 'bpl set, or height % box +0x39c8 == 0 (A); B uses box +0x4538 (#6023)',
            'l1': 'only when bpl is set (A je 0x5a07fed, B je 0x5a0884d)',
            'label': "'freeze' (6 bytes) when r13b set, else 'periodic' (8 bytes)",
        },
        'bytes': {
            'A': '%s -> 0x4e49960 (edx=1) -> 0x4e35e90 -> 0x4e4af80 -> %s, config 0x01000400'
                 % (hex(STATE_A), hex(SERIALISE_A)),
            'B': '%s -> ... -> 0x4e4b3f0 -> %s, config 0x01000400' % (hex(STATE_B), hex(SERIALISE_B)),
            'passed': 'returned 0x38-byte result +0x8 (ptr) and +0x10 (len)',
            'path': "0x5942870 with 'abci_state' (slot 0x64aa220 -> 0x929ae3)",
        },
        'record': '{ptr, len, &digest (rsp+0x80, from digest step output rsp+0x130), &height (rsp+0x40)}, edx = 1',
        'after': {
            'l1_map_insert': hex(L1_MAP_INSERT) + '(engine value +0x3e0, height, &l1); trims at 0x33',
            'digest_map_insert': hex(DIGEST_MAP_INSERT) + '(engine value +0x400, height, &digest); trims at 0x33',
            'direct_calls': inserts,
        },
        'other_sites': others,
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
    print(f"other_sites={len(result['other_sites'])} l1_inserts={len(result['after']['direct_calls'][hex(L1_MAP_INSERT)])}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
