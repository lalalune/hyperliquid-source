#!/usr/bin/env python3
"""Authenticate node115 runtime entry/handoff and selected runtime initialization/exit boundaries.

Static decoding only. No captured instructions or system-call models are executed.
"""
import argparse
import bisect
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elf_index import sections
from fde_extents import eh_frame_records, uleb

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
PACKET = ROOT / 'research/work-items/RE-001-runtime-entry-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES = {
    'main': (0x2cef8f0, 0x2cef917),
    'runtime': (0x5c99970, 0x5c9a045),
    'callback_once': (0x292e230, 0x292e23d),
    'callback_shared': (0x292c5c0, 0x292c5cd),
    'callback_direct': (0x2c7bb70, 0x2c7bb75),
    'elf_entry_context': (0x1419300, 0x1419326),
}
PRIMARY = ('main', 'runtime', 'callback_once', 'callback_shared', 'callback_direct')
ANCHORS = {
    'entry_handoff': (0x1419318, '488d3dd1658d01ff1533610c05f4'),
    'main_arguments': (0x2cef8f0, '504889f14863d7488d05728afeff48890424488d353f1275034889e74531c0ff151b737f0359c3'),
    'thread_counter': (0x5c99987, '49c7c0e0fbffff644d8b084d85c97526488b05b266860066904883f8ff0f84ca0400004c8d4801f04c0fb10d9966860075e7644d8908488955b048894da848897da0488975984c890d14668600'),
    'poll_arguments_errno_dispatch': (0x5c99a10, 'be030000004889df31d241ffd683f8ff0f853101000041ffd78b0883f90474e083f9160f877f0100004989c6b8001840000fa3c80f836e010000'),
    'fcntl0_repair': (0x5c99a4a, '31ffbe0100000031c0ff15bfef8400bbffffffff83f8ff752741833e097521488d3dee5f7bfabe0200000031d231c0ff15492e850089c383f8ff0f842e010000'),
    'fcntl1_repair': (0x5c99a8a, 'bf01000000be0100000031c0ff157cef840083f8ff753941833e09753383fbff740d89dfff15342e850083f8ff7521488d3d9e5f7bfabe0200000031d231c0ff15f92d850089c383f8ff0f84de000000'),
    'fcntl2_repair': (0x5c99ada, 'bf02000000be0100000031c0ff152cef840083f8ff753741833e09753183fbff740d89dfff15e42d850083f8ff751f488d3d4e5f7bfabe0200000031d231c0ff15a92d850083f8ff0f8490000000'),
    'sigpipe_dispatch': (0x5c99b28, '4180fd030f87f2030000be01000000410fb6c5488d0da6ebcafa486304814801c8ffe0c605aa64860001e985000000'),
    'poll_success_repair': (0x5c99b57, '41beffffffff4c8b3d642d85004c8b257d2d850031db4889d84883f81874b2488d5808f6840506ffffff204889d874e94183feff74104489f741ffd483f8ff74054889d8ebd3488d3dba5e7bfabe0200000031d231c041ffd74189c683f8ff75e0ff155a298500'),
    'signal_and_page_size': (0x5c99bbe, '31f6c6053564860001bf0d000000ff15362c85004883f8ff0f84da020000bf1e000000ff15092485004889055a6486004c8b2553648600'),
    'pthread_query': (0x5c99c18, 'ff1502138500488db500ffffff4889c7ff15c22c850089c385c0410f94c77405e989000000'),
    'guard_calculation': (0x5c99c3d, '48c745b80000000048c745c800000000488dbd00ffffff488d75b8488d55c8ff15962c85008945c485c00f85890200004c8b6db8488dbd00ffffffff15222985008945c085c00f857a0200004d85e40f84b00200004c89e84c09e048c1e820740a4c89e831d249f7f4eb084489e831d241f7f44c89e04829d04885d2480f44c24901c54d89ee4d29e6'),
    'fault_handlers': (0x5c99d0d, '488d9500ffffffbf0b00000031f6ff15ef2785004883bd00ffffff00755e0fb6050e63860084c0752ac6050363860001bf01000000e809a10000488905ea62860085db750b4c89f74c89eee8f38b00004531ffc7458804000008488d0592a3000048898500ffffff488db500ffffffbf0b00000031d2ff1587278500488d9500ffffffbf0700000031f6ff15732785004883bd00ffffff00755c0fb6059262860084c07528c6058762860001bf01000000e88da000004889056e6286004584ff740b4c89f74c89eee8768b0000c7458804000008488d0518a3000048898500ffffff488db500ffffffbf0700000031d2ff150d278500'),
    'argv_callback_exit_guard': (0x5c99e03, '488b45b0488905f2618600488b45a8488905ef618600488b7da0488b4598ff50284863d88b05634f860085c0754dff15916184004889c131c0f0480fb10d3362860075154889d84881c4d80000005b415c415d415e415f5dc34839c80f847f000000488b1d942a85000f1f4000ffd3ebfc'),
    'cleanup_once_dispatch': (0x5c99e7e, 'c645c801488d45c848898500ffffff488d3dfc4e8600488d0d1d8d82004c8d05b6998200488d9500ffffff31f6ff153f5b8400e97bffffff'),
    'callback_once': (0x292e230, '50488b3fe837d9340031c059c3'),
    'callback_shared': (0x292c5c0, '50488b3fe8a7f5340031c059c3'),
    'callback_direct': (0x2c7bb70, '50ffd758c3'),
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
    _exact_dict(ANCHORS, "anchors")
    _exact_pinned(ANCHORS, "anchors")
    _exact_int(CS_ARCH_X86, "cs arch x86", 1 << 512, -(1 << 512))
    _exact_int(CS_GRP_JUMP, "cs grp jump", 1 << 512, -(1 << 512))
    _exact_int(CS_MODE_64, "cs mode 64", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_tuple(PRIMARY, "primary")
    _exact_pinned(PRIMARY, "primary")
    _exact_dict(RANGES, "ranges")
    _exact_pinned(RANGES, "ranges")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_int(X86_OP_IMM, "x86 op imm", 1 << 512, -(1 << 512))
    _exact_int(X86_OP_MEM, "x86 op mem", 1 << 512, -(1 << 512))
    _exact_int(X86_REG_RIP, "x86 reg rip", 1 << 512, -(1 << 512))

def require(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    if not condition:
        raise ValueError(message)


def digest(data):
    _exact_image_data(data, "data")
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    if type(pairs) not in (list, tuple):
        raise ValueError("pairs must be an exact list or tuple")
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate JSON key')
    return result


class Image:
    def __init__(self, data):
        _exact_image_data(data, "data")
        self.data = bytes(data)
        self.sections = sections(self.data)
        self.by_name = {s['name']: s for s in self.sections}
        require(len(self.by_name) == len(self.sections), 'duplicate section name')
        require(struct.unpack_from('<H', self.data, 18)[0] == 62, 'not x86-64')
        self.cies, self.fdes = eh_frame_records(self.data, self.sections)
        self.fdes.sort(key=lambda f: f['start'])
        self.starts = [f['start'] for f in self.fdes]
        require(len(set(self.starts)) == len(self.starts), 'duplicate FDE start')
        self.relocations = {}
        for sec in self.sections:
            if sec['type'] != 4:
                continue
            require(sec['size'] % 24 == 0, 'partial RELA')
            for off in range(sec['offset'], sec['offset'] + sec['size'], 24):
                dst, info, addend = struct.unpack_from('<QQq', self.data, off)
                require(dst not in self.relocations, 'duplicate relocation destination')
                self.relocations[dst] = dict(slot=hex(dst), kind=info & 0xffffffff,
                    symbol_index=info >> 32, addend=addend, file_offset=hex(off),
                    record_hex=self.data[off:off + 24].hex())
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True

    def offset(self, va, length):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(length, "length", 1 << 512, -(1 << 512))
        require(type(length) is int and length > 0, 'nonpositive read')
        hits = [s['offset'] + va - s['address'] for s in self.sections
                if s['type'] != 8 and s['address'] <= va and va + length <= s['address'] + s['size']]
        require(len(hits) == 1, f'unmapped/ambiguous read {va:#x}+{length}')
        return hits[0]

    def read(self, va, length):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(length, "length", 1 << 512, -(1 << 512))
        off = self.offset(va, length)
        return self.data[off:off + length]

    def owner(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        index = bisect.bisect_right(self.starts, va) - 1
        if index >= 0 and va < self.fdes[index]['end']:
            return self.fdes[index]
        return None

    def decode(self, start, end):
        _exact_int(start, "start", 1 << 512, -(1 << 512))
        _exact_int(end, "end", 1 << 512, -(1 << 512))
        raw = self.read(start, end - start)
        decoded = list(self.md.disasm(raw, start))
        require(decoded and sum(i.size for i in decoded) == len(raw), 'incomplete decode')
        starts = {i.address for i in decoded}
        for ins in decoded:
            if ins.group(CS_GRP_JUMP) and ins.operands[0].type == X86_OP_IMM:
                target = ins.operands[0].imm
                require(not start <= target < end or target in starts, 'branch inside instruction')
        return decoded

    def binding(self, slot):
        _exact_int(slot, "slot", 1 << 512, -(1 << 512))
        row = self.relocations.get(slot)
        if row is None:
            return None
        row = dict(row)
        if row['symbol_index']:
            sym = self.by_name['.dynsym']
            index = row['symbol_index']
            require(index * 24 + 24 <= sym['size'], 'dynsym out of bounds')
            name = struct.unpack_from('<I', self.data, sym['offset'] + index * 24)[0]
            strings = self.by_name['.dynstr']
            require(name < strings['size'], 'dynstr out of bounds')
            off = strings['offset'] + name
            end = self.data.find(b'\0', off, strings['offset'] + strings['size'])
            require(end >= 0, 'unterminated dynsym name')
            row['symbol'] = self.data[off:end].decode('ascii')
        elif row['kind'] == 8:
            row['target'] = hex(row['addend'])
            owner = self.owner(row['addend'])
            if owner:
                row['target_fde'] = [hex(owner['start']), hex(owner['end'])]
        return row


def instruction(ins):
    _exact_obj(ins, "ins")
    return {'va': hex(ins.address), 'bytes': bytes(ins.bytes).hex(),
            'mnemonic': ins.mnemonic, 'operands': ins.op_str}


def exception_sites(image, frame, starts):
    """Read the bounded LSDA header/call-site table; action semantics stay open."""
    _exact_obj(image, "image")
    _exact_dict(frame, "frame")
    if type(starts) not in (list, tuple):
        raise ValueError("starts must be an exact list or tuple")
    va = frame['lsda']
    if va is None:
        return None
    sec = image.by_name['.gcc_except_table']
    require(sec['address'] <= va < sec['address'] + sec['size'], 'LSDA outside section')
    begin = image.offset(va, 1)
    pos, limit, data = begin, sec['offset'] + sec['size'], image.data
    require(data[pos] == 0xff, 'unsupported LPStart encoding')
    typ = data[pos + 1]
    pos += 2
    type_base = None
    if typ == 0x9b:
        delta, pos = uleb(data, pos, limit)
        type_base = pos + delta
        require(type_base <= limit, 'LSDA type table outside section')
    else:
        require(typ == 0xff, 'unsupported type encoding')
    require(data[pos] == 1, 'unsupported call-site encoding')
    size, pos = uleb(data, pos + 1, limit)
    end = pos + size
    require(end <= limit, 'truncated call-site table')
    rows, previous = [], frame['start']
    while pos < end:
        first, values = pos, []
        for _ in range(4):
            value, pos = uleb(data, pos, end)
            values.append(value)
        offset, length, landing, action = values
        start = frame['start'] + offset
        pad = frame['start'] + landing if landing else None
        require(previous <= start <= start + length <= frame['end'], 'LSDA interval invalid')
        require(pad is None or pad in starts, 'landing pad not an instruction')
        previous = start + length
        rows.append({'start': hex(start), 'end_exclusive': hex(start + length),
                     'landing_pad': hex(pad) if pad else None, 'action_index': action,
                     'hex': data[first:pos].hex()})
    require(pos == end, 'LSDA table overrun')
    return {'va': hex(va), 'header_and_call_sites_hex': data[begin:end].hex(),
            'type_encoding': typ, 'type_table_file_offset': hex(type_base) if type_base else None,
            'action_records_decoded': False, 'rows': rows}


def mapped_data(image, address, size):
    """Distinguish file bytes from the actual writable PT_LOAD zero tail."""
    _exact_obj(image, "image")
    _exact_int(address, "address", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    data = image.data
    off = struct.unpack_from('<Q', data, 32)[0]
    entsize, count = struct.unpack_from('<HH', data, 54)
    require(entsize == 56, 'program header width')
    hits = []
    for i in range(count):
        p = struct.unpack_from('<IIQQQQQQ', data, off + i * entsize)
        if p[0] == 1 and p[3] <= address and address + size <= p[3] + p[6]:
            hits.append(p)
    require(len(hits) == 1, 'ambiguous/outside PT_LOAD data')
    p = hits[0]
    if address + size <= p[3] + p[5]:
        pos = p[2] + address - p[3]
        raw = data[pos:pos + size]
        require(len(raw) == size, 'file data truncated')
        return {'kind': 'file', 'file_offset': hex(pos), 'hex': raw.hex()}
    require(address >= p[3] + p[5] and p[1] & 2, 'partial or nonwritable zero tail')
    return {'kind': 'writable_PT_LOAD_zero_tail', 'hex': bytes(size).hex(),
            'zero_start': hex(p[3] + p[5]), 'zero_end': hex(p[3] + p[6])}


def unique_slot(image, slot, kind, target):
    _exact_obj(image, "image")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    if type(kind) is bool or type(kind) is float or (isinstance(kind, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(kind) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("kind must be exact")
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    require(not any(slot - 7 <= x < slot + 8 and x != slot for x in image.relocations),
            'overlapping slot writer')
    b = image.binding(slot)
    require(b is not None and b['kind'] == kind, 'missing/wrong relocation kind')
    if kind == 8:
        require(b['symbol_index'] == 0 and b['addend'] == target, 'RELATIVE target mismatch')
    else:
        require(b['symbol_index'] > 0 and b.get('symbol') == target and b['addend'] == 0,
                'named import mismatch')
    return b


def no_writers(image, start, size):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    require(not any(start - 7 <= slot < start + size for slot in image.relocations),
            'unexpected relocation overlapping selected data')


def extract(image):
    _exact_obj(image, "image")
    require(struct.unpack_from('<Q', image.data, 24)[0] == 0x1419300, 'ELF entry changed')
    comment = image.by_name['.comment']
    comment_raw = image.data[comment['offset']:comment['offset'] + comment['size']]
    require(b'rustc version 1.95.0 (59807616e 2026-04-14)\0' in comment_raw, 'compiler comment changed')
    bodies, decoded, exceptions = [], {}, {}
    for name, (start, end) in RANGES.items():
        overlaps = [f for f in image.fdes if f['start'] < end and start < f['end']]
        require(len(overlaps) == 1 and (overlaps[0]['start'], overlaps[0]['end']) == (start, end),
                'unique complete FDE extent changed')
        f = overlaps[0]
        ins = image.decode(start, end); decoded[name] = ins
        row = {'name': name, 'role': 'primary' if name in PRIMARY else 'context only',
               'start': hex(start), 'end_exclusive': hex(end), 'bytes': end-start,
               'sha256': digest(image.read(start, end-start)), 'instructions': len(ins)}
        for key in ('fde', 'cie'):
            va = f[key]; n = struct.unpack('<I', image.read(va, 4))[0] + 4
            row[key+'_va'] = hex(va); row[key+'_hex'] = image.read(va, n).hex()
        bodies.append(row)
        exceptions[name] = exception_sites(image, f, {i.address for i in ins})
    for name, (va, expected) in ANCHORS.items():
        require(image.read(va, len(bytes.fromhex(expected))).hex() == expected,
                'semantic anchor changed: '+name)
    relative = {0x64e6c30: 0x5c99970, 0x6440b60: 0x292e230,
                0x6440b68: 0x292c5c0, 0x6440b70: 0x292c5c0,
                0x64df9f0: 0x5c87d50}
    imports = {0x64df458:'__libc_start_main', 0x64e2320:'poll', 0x64dffc8:'__errno_location',
        0x64e8a18:'fcntl', 0x64ec8c8:'open64', 0x64ec8e8:'dup', 0x64ec518:'abort',
        0x64ec808:'signal', 0x64ebff0:'sysconf', 0x64eaf20:'pthread_self',
        0x64ec8f0:'pthread_getattr_np', 0x64ec8f8:'pthread_attr_getstack',
        0x64ec5a0:'pthread_attr_destroy', 0x64ec510:'sigaction', 0x64ec900:'pause'}
    bindings = [unique_slot(image, s, 8, t) for s,t in relative.items()]
    bindings += [unique_slot(image, s, 6, t) for s,t in imports.items()]
    header = image.read(0x6440b48,24)
    require(header == struct.pack('<QQQ',0,8,8), 'callback vtable header mismatch')
    require(not any(0x6440b48-7 <= s < 0x6440b60 for s in image.relocations),
            'unexpected vtable header writer')
    no_writers(image, 0x9486e8, 16)
    table = image.read(0x9486e8,16)
    destinations = [0x9486e8+x for x in struct.unpack('<4i',table)]
    require(destinations == [0x5c99bc7,0x5c99b4b,0x5c99bc0,0x5c99bbe], 'sigpipe jump table changed')
    literals = {'dev_null':(0x44fa5e,b'/dev/null\0'),
        'pollfd_1_2':(0x453950,struct.pack('<QQ',1,2))}
    literal_rows=[]
    for name,(va,raw) in literals.items():
        no_writers(image, va, len(raw))
        require(image.read(va,len(raw)) == raw,'literal mismatch: '+name)
        literal_rows.append({'name':name,'va':hex(va),'hex':raw.hex()})
    calls, refs = [], []
    for name, insns in decoded.items():
        for ins in insns:
            if ins.mnemonic in ('call','jmp'):
                row={'owner':name,**instruction(ins)}; op=ins.operands[0]
                if op.type == X86_OP_IMM:
                    row['direct_target']=hex(op.imm)
                    f=image.owner(op.imm)
                    if f: row['target_fde']=[hex(f['start']),hex(f['end'])]
                elif op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    slot=ins.address+ins.size+op.mem.disp
                    row['slot']=hex(slot); row['binding']=image.binding(slot)
                else:
                    row['resolution']='register/memory indirect; selected reaching definitions in CONTRACT.md'
                if ins.mnemonic == 'call' and exceptions[name]:
                    hits=[r for r in exceptions[name]['rows'] if int(r['start'],16)<=ins.address<int(r['end_exclusive'],16)]
                    require(len(hits)<=1,'ambiguous exception call interval')
                    row['exception_interval']=hits[0] if hits else None
                calls.append(row)
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    address=ins.address+ins.size+op.mem.disp
                    refs.append({'owner':name,'site':hex(ins.address),'referent':hex(address),
                        'operand_width':op.size,'data':mapped_data(image,address,max(1,op.size)),
                        'binding':image.binding(address)})
    globals_={}
    for name,va,size in [('thread_counter',0x6500050,8),('main_thread',0x64fffe8,8),
            ('sigpipe_explicit',0x64ffffc,1),('argc',0x6500000,8),('argv',0x6500008,8),
            ('exit_owner',0x6500078,8),('cleanup_once',0x64fed90,4)]:
        no_writers(image, va, size)
        globals_[name]={'va':hex(va),'size':size,**mapped_data(image,va,size)}
    naming=[image.binding(s) for s,r in image.relocations.items()
            if r['kind']==8 and r['addend'] in {RANGES[n][0] for n in PRIMARY}]
    return {'target_sha256':SHA256,'primary_bytes':sum(b['bytes'] for b in bodies if b['role']=='primary'),
        'coordinate_system':'linked ELF virtual address','bodies':bodies,
        'elf_entry':'0x1419300', 'comment_hex':comment_raw.hex(),
        'compiler_string_is_not_build_provenance':True,
        'instructions':{n:[instruction(i) for i in v] for n,v in decoded.items()},
        'semantic_anchors':{n:{'va':hex(a),'hex':h} for n,(a,h) in ANCHORS.items()},
        'selected_bindings':bindings,'vtable':{'va':'0x6440b48','bytes':48,
            'raw_hex':image.read(0x6440b48,48).hex(),'header_hex':header.hex()},
        'sigpipe_table':{'va':'0x9486e8','raw_hex':table.hex(),'targets':[hex(x) for x in destinations]},
        'literals':literal_rows,'globals':globals_,'calls_and_jumps':calls,'rip_references':refs,
        'exception_tables':exceptions,'primary_naming_relocations':naming,
        'relocations_scanned':len(image.relocations),'captured_binary_executed':False,
        'instruction_emulation':False,'whole_runtime_equivalence':False}


def analyze(data):
    _exact_image_data(data, "data")
    require(len(data)==105896032 and digest(data)==SHA256,'node115 identity mismatch')
    return extract(Image(data))


def native_bytes(text, start, end):
    """Only collect actual disassembler instruction byte columns; no text emulation."""
    _exact_str(text, "text")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    rows = []
    for line in text.splitlines():
        m = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}(?:\s+|$))+)', line)
        if m and start <= int(m[1], 16) < end:
            raw = bytes.fromhex(m[2])
            rows.append((int(m[1], 16), raw))
    cursor = start
    for va, raw in rows:
        require(va == cursor and raw, 'native disassembly gap/overlap')
        cursor += len(raw)
    require(cursor == end, 'native disassembly incomplete')
    # Apple LLVM prints LOCK as a standalone byte row. Join only an exact F0
    # row and its contiguous following instruction, preserving every byte.
    merged = []
    i = 0
    while i < len(rows):
        va, raw = rows[i]
        if raw == b'\xf0':
            require(i + 1 < len(rows), 'orphan LOCK prefix')
            following, tail = rows[i + 1]
            require(following == va + 1, 'noncontiguous LOCK prefix')
            joined = raw + tail
            md = Cs(CS_ARCH_X86, CS_MODE_64)
            decoded = list(md.disasm(joined, va))
            require(len(decoded) == 1 and decoded[0].size == len(joined)
                    and decoded[0].mnemonic.startswith('lock '), 'invalid LOCK grouping')
            raw = joined
            i += 1
        merged.append((va, raw))
        i += 1
    return merged


def export(binary, output):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    data = Path(binary).read_bytes()
    report = analyze(data)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    gnu = os.environ.get('GNU_OBJDUMP', 'objdump')
    llvm = os.environ.get('LLVM_OBJDUMP', 'llvm-objdump')
    exports, commands = {}, []
    # Both providers consume exactly the already authenticated byte snapshot.
    with tempfile.TemporaryDirectory() as directory:
        snapshot = Path(directory) / 'node115'
        snapshot.write_bytes(data)
        for label, exe in [('gnu', gnu), ('llvm', llvm)]:
            for name, (start, end) in RANGES.items():
                args = [exe, '-d', '--start-address=' + hex(start), '--stop-address=' + hex(end)]
                args += ['-M', 'intel', '--insn-width=16'] if label == 'gnu' else ['--x86-asm-syntax=intel']
                args.append(str(snapshot))
                process = subprocess.run(args, capture_output=True)
                stdout = process.stdout.replace(str(snapshot).encode(), b'<authenticated-node115>')
                stderr = process.stderr.replace(str(snapshot).encode(), b'<authenticated-node115>')
                (output / f'{name}.{label}.txt').write_bytes(stdout)
                (output / f'{name}.{label}.stderr').write_bytes(stderr)
                require(process.returncode == 0, f'{label} export failed: {stderr.decode(errors="replace")}')
                rows = native_bytes(stdout.decode(), start, end)
                expected = [(int(i['va'], 16), bytes.fromhex(i['bytes'])) for i in report['instructions'][name]]
                require(rows == expected, f'{label} {name} instruction boundaries/bytes disagree')
                exports[f'{name}.{label}.txt'] = stdout
                commands.append({'provider': label, 'name': name,
                    'argv': [str(x).replace(str(snapshot), '<authenticated-node115>') for x in args],
                    'exit_code': process.returncode, 'stdout_sha256': digest(stdout),
                    'stderr_hex': stderr.hex(), 'instruction_rows': len(rows),
                    'lock_prefix_presentation_only': True})
    for name, value in exports.items():
        (output / name).write_bytes(value)
    (output / 'records.json').write_text(json.dumps(report, indent=2) + '\n')
    (output / 'native-commands.json').write_text(json.dumps(commands, indent=2) + '\n')
    return report



def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=TARGET)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    report = export(args.binary, args.output) if args.output else analyze(args.binary.read_bytes())
    print(json.dumps({'primary_bytes': report['primary_bytes'], 'fdes': len(report['bodies']),
                      'captured_binary_executed': False}))

if __name__ == '__main__': main()
