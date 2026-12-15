#!/usr/bin/env python3
"""Bind the node #115 non-validator catch-up task poll 0x2b1df60 (69th stage).

Stage 68 found a third layout-A abci step 0x2d25620, reached only from the
task poll 0x2b1df60. This tool binds that poll's loop:

1. the poll is reached only through the R_X86_64_RELATIVE word at 0x6449fb0;
   before its loop it calls the shim 0x2d275d0 once and sets the block
   counter [rsp+0x28] to 0;
2. each iteration receives through 0x2b149d0 (its only direct call); a zero
   result panics with the message at 0x60608e ("client block recver ended
   before valid block") through slot 0x64df6b8; the receiver itself is not
   followed (networking boundary);
3. a received block goes through 0x2774590 (only direct call 0x2b1e3ee),
   whose only call of the wrapper 0x2d23610 leads to the stage 68 step;
4. the counter is incremented and saturates at u64::MAX; the box consensus
   time (+0x60 qword, +0x68 dword) is loaded;
5. caught-up test: counter >= 6 and the box consensus time plus 2 s +
   500000000 ns (time-of-day add slot 0x64e0f78, overflow / 86400 days via
   date add slot 0x64e0aa0, fallback tuple 0x4679d0) is strictly later than
   the wall clock (date signed, then seconds, then fraction);
6. otherwise, when counter % 10 == 0, it logs template 0x44bccf
   ("... [n_abci_blocks_seen: {}]") with the message at 0x606039
   ("non-validator abci state not caught up yet");
7. when caught up, it logs template 0x4309cd ("[abci_time] [wall_time]
   [round] [height]") with the message at 0x606063 ("using initial abci
   state from non-validator"), box +0x30 as the round argument, and copies
   the 0x470-byte engine value out of its state.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses; ends are exclusive.
"""
import argparse
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import fixed, read_va, relative_relocations, rip_target, text

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-nonvalidator-catchup-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

POLL = (0x2b1df60, 0x2b1f5f2)
POLL_RELOC = 0x6449fb0
SHIM, RECV, PER_BLOCK, WRAPPER, STEP = 0x2d275d0, 0x2b149d0, 0x2774590, 0x2d23610, 0x2d25620
STRINGS = {
    0x606039: b'non-validator abci state not caught up yet',
    0x606063: b'using initial abci state from non-validator',
    0x60608e: b'client block recver ended before valid block',
}
TEMPLATES = {
    0x44bccf: b' @@ [n_abci_blocks_seen: ',
    0x4309cd: b' @@ [abci_time: ',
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
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_path(PACKET, "packet")
    _exact_int(PER_BLOCK, "per block", 1 << 64, -(1 << 63))
    _exact_tuple(POLL, "poll")
    _exact_pinned(POLL, "poll")
    _exact_int(POLL_RELOC, "poll reloc", 1 << 64, -(1 << 63))
    _exact_int(RECV, "recv", 1 << 64, -(1 << 63))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_int(SHIM, "shim", 1 << 64, -(1 << 63))
    _exact_int(STEP, "step", 1 << 64, -(1 << 63))
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")
    _exact_dict(TEMPLATES, "templates")
    _exact_pinned(TEMPLATES, "templates")
    _exact_int(WRAPPER, "wrapper", 1 << 64, -(1 << 63))

def movabs(reg_byte, value):
    _exact_int(reg_byte, "reg_byte", 255)
    _exact_int(value, "value", 1 << 128, -(1 << 128))
    return (b'\x48' + bytes([reg_byte]) + struct.pack('<Q', value)).hex()


FIXED = {
    # loop entry: counter = 0
    0x2b1e1fd: '48c744242800000000',            # mov qword [rsp+0x28], 0
    # receive result: zero -> recver-ended panic
    0x2b1e257: '4883bc249001000000',            # cmp qword [rsp+0x190], 0
    0x2b1e260: '0f84590d0000',                  # je 0x2b1efbf
    # saturating counter increment
    0x2b1e5f6: '488b442428',                    # mov rax, [rsp+0x28]
    0x2b1e5fb: '48ffc0',                        # inc rax
    0x2b1e5fe: '48c7c1ffffffff',                # mov rcx, -1
    0x2b1e605: '480f44c1',                      # cmove rax, rcx
    0x2b1e609: '4889442428',                    # mov [rsp+0x28], rax
    # box consensus time (+0x60 qword, +0x68 dword)
    0x2b1e616: '488b4860',                      # mov rcx, [rax+0x60]
    0x2b1e622: '8b4868',                        # mov ecx, [rax+0x68]
    # counter >= 6
    0x2b1e652: '4883f806',                      # cmp rax, 6
    0x2b1e65e: '0f8245010000',                  # jb 0x2b1e7a9 (skip test)
    # deadline = consensus time + 2 s + 500000000 ns
    0x2b1e682: 'ba02000000',                    # mov edx, 2
    0x2b1e692: 'b90065cd1d',                    # mov ecx, 500000000
    0x2b1e6a5: movabs(0xb9, 0xffdf3b645a1cac08),
    0x2b1e6b2: movabs(0xba, 0xffbe76c8b4395810),
    0x2b1e6c5: movabs(0xb9, 0xffff574000000000),
    0x2b1e6d2: movabs(0xba, 0xfffeae7ffffeae81),
    0x2b1e6f6: movabs(0xb9, 0x1845c8a0ce512957),  # /86400 magic
    0x2b1e70a: '48c1ea0d',                      # shr rdx, 13
    # deadline vs wall clock (date signed, seconds, fraction)
    0x2b1e744: '8b12',                          # mov edx, [rdx]          (deadline date)
    0x2b1e746: '3b542474',                      # cmp edx, [rsp+0x74]     (now date)
    0x2b1e74a: '0f9fc2',                        # setg dl
    0x2b1e784: '8b09',
    0x2b1e786: '3b4c2478',                      # seconds
    0x2b1e78a: '0f97c2',                        # seta dl
    0x2b1e78f: '8b00',
    0x2b1e791: '3b44247c',                      # fraction
    0x2b1e795: '760d',                          # jbe 0x2b1e7a4 (not later -> not caught up)
    0x2b1e797: 'e917030000',                    # jmp 0x2b1eab3 (caught up)
    0x2b1e79c: '84d2',                          # test dl, dl
    0x2b1e79e: '0f850f030000',                  # jne 0x2b1eab3 (caught up)
    # counter % 10 == 0 -> log
    0x2b1e7a9: movabs(0xb9, 0xcccccccccccccccd),
    0x2b1e7b3: '480fafc1',                      # imul rax, rcx
    0x2b1e7b7: '48d1c8',                        # ror rax, 1
    0x2b1e7ba: movabs(0xb9, 0x199999999999999a),
    0x2b1e7c4: '4839c8',                        # cmp rax, rcx
    0x2b1e7cf: '0f83cb010000',                  # jae 0x2b1e9a0 (no log)
    # caught up: round = box +0x30; engine value copy 0x470
    0x2b1eabb: '488b4030',                      # mov rax, [rax+0x30]
    0x2b1ecc9: 'ba70040000',                    # mov edx, 0x470
}
REFERENCES = (
    (0x2b1e1f8, b'\xe8', 5, SHIM),
    (0x2b1e252, b'\xe8', 5, RECV),
    (0x2b1e3ee, b'\xe8', 5, PER_BLOCK),
    (0x27745e0, b'\xe8', 5, WRAPPER),
    (0x2b1e697, b'\xff\x15', 6, 0x64e0f78),      # time-of-day add
    (0x2b1e710, b'\xff\x15', 6, 0x64e0aa0),      # date add
    (0x2b1e75c, b'\x48\x8d\x0d', 7, 0x4679d4),   # fallback tuple seconds
    (0x2b1e879, b'\x48\x8d\x05', 7, 0x606039),
    (0x2b1e94e, b'\x48\x8d\x3d', 7, 0x44bccf),
    (0x2b1eb71, b'\x48\x8d\x05', 7, 0x606063),
    (0x2b1ec78, b'\x48\x8d\x3d', 7, 0x4309cd),
    (0x2b1ecce, b'\xff\x15', 6, 0x64df508),      # memcpy slot
    (0x2b1efbf, b'\x48\x8d\x3d', 7, 0x60608e),
    (0x2b1efd2, b'\xff\x15', 6, 0x64df6b8),      # panic with message
)


def call_census(data, targets):
    _exact_image_data(data)
    if type(targets) not in (list, tuple):
        raise ValueError("targets must be an exact list or tuple")
    for _item in targets:
        _exact_int(_item, "target", 1 << 128, -(1 << 128))
    _exact_tables()
    base, code = text(data)
    want = set(targets)
    out = {t: [] for t in targets}
    for m in re.finditer(rb'\xe8', code):
        i = m.start()
        if i + 5 <= len(code):
            t = base + i + 5 + struct.unpack_from('<i', code, i + 1)[0]
            if t in want:
                out[t].append(base + i)
    return out


def bind(data, fdes):
    _exact_image_data(data)
    _exact_fdes(fdes)
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    for va, text_ in STRINGS.items():
        if read_va(data, va, len(text_)) != text_:
            raise ValueError(f'string at {va:#x} changed')
    for va, piece in TEMPLATES.items():
        if piece not in read_va(data, va, 0x60):
            raise ValueError(f'template at {va:#x} changed')
    if relative_relocations(data).get(POLL_RELOC) != POLL[0]:
        raise ValueError('poll relocation changed')
    hits = [f for f in fdes if f['start'] == POLL[0]]
    if len(hits) != 1 or hits[0]['end'] != POLL[1]:
        raise ValueError('poll FDE changed')
    census = call_census(data, (POLL[0], SHIM, RECV, PER_BLOCK, WRAPPER))
    expect = {POLL[0]: [], SHIM: [0x2b1e1f8], RECV: [0x2b1e252], PER_BLOCK: [0x2b1e3ee], WRAPPER: [0x27745e0]}
    if census != expect:
        raise ValueError('call census changed')

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'poll': {'fde': [hex(v) for v in POLL], 'reached_by': 'R_X86_64_RELATIVE at %s, no direct call' % hex(POLL_RELOC)},
        'loop_entry': {'shim_call': hex(0x2b1e1f8) + ' -> ' + hex(SHIM), 'counter_reset': hex(0x2b1e1fd) + ' [rsp+0x28] = 0'},
        'receive': {
            'call': hex(0x2b1e252) + ' -> ' + hex(RECV) + ' (only direct call; receiver not followed)',
            'end': 'result word 0 -> %s message %s via slot 0x64df6b8' % (hex(0x2b1efbf), STRINGS[0x60608e].decode()),
        },
        'per_block': '%s -> %s; its only call of %s is %s; %s reaches the stage 68 step %s'
                     % (hex(0x2b1e3ee), hex(PER_BLOCK), hex(WRAPPER), hex(0x27745e0), hex(WRAPPER), hex(STEP)),
        'counter': '[rsp+0x28] += 1, saturating at u64::MAX (%s)' % hex(0x2b1e605),
        'caught_up': {
            'requires': 'counter >= 6 (%s) and box consensus time (+0x60/+0x68) + 2 s + 500000000 ns '
                        'strictly later than the wall clock' % hex(0x2b1e652),
            'deadline': 'slot 0x64e0f78 (time of day add), days = overflow / 86400 (magic 0x1845c8a0ce512957 >> 13), '
                        'slot 0x64e0aa0 (date add); failure -> fallback tuple 0x4679d0',
            'compare': 'date signed (setg), then seconds (seta), then fraction (jbe -> not caught up)',
            'log': 'template 0x4309cd [abci_time][wall_time][round][height], message 0x606063 %r, round = box +0x30'
                   % STRINGS[0x606063].decode(),
            'engine_value_copy': '0x470 bytes via slot 0x64df508 at %s' % hex(0x2b1ecce),
        },
        'not_caught_up_log': {
            'when': 'counter % 10 == 0 (multiply by 0xcccccccccccccccd, ror 1, compare 0x199999999999999a)',
            'log': 'template 0x44bccf [n_abci_blocks_seen], message 0x606039 %r' % STRINGS[0x606039].decode(),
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
    generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print('catch-up poll bound')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
