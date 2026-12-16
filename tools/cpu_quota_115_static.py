#!/usr/bin/env python3
"""Bind node115 quota conversion, logical count and CPU-cache publication.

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
PACKET = ROOT / 'research/work-items/RE-002-cpu-quota-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES = {'initializer': (96108880, 96115346), 'once_adapter': (96115360, 96115378), 'logical_getter': (96116160, 96116472), 'ceil_context': (104794336, 104794455)}
PRIMARY = ("initializer", "once_adapter", "logical_getter")
BODY_SHA = {'initializer': '5ff2cd4a0bd20ef0f61cb4b121ee2a615aed6ba69cc453df9a265fecf462a542', 'once_adapter': 'bc2395e15c31b9263eb33e7e963124562e3642aed0347cfe7402eddec57be203', 'logical_getter': 'b3003bed1f9219847b3e5a01145691ce8772966d5a4d7173897be1ea58024ea8', 'ceil_context': 'b30c110bcf2fffcb0eb2dd79b997445de60b6a22c6f081837d2e553668ab7257'}
ANCHORS = {'quota_v1_v2_dispatch': (96112953, '4c39fd0f84dcf0ffff4901def6442407017439488d0dcc5cd9fa488dbc24f000000041b8070000004c89ee4c89f2e8140f0000488b9c24f00000004c39fb0f85f000000041b701e95e040000488d1524a08afab9100000004c89ef4c89f6e8640d000041b7014883f8010f858b0100004989d4488d15735cd9fab9110000004c89ef4c89f6e83d0d00004883f8010f85160400004885d274ab'), 'binary64_conversion_and_division': (96113106, '66490f6eccf30f7e1531808afa660f62ca660f281d856f8afa660f5ccb660f28c1660f15c1f20f58c166480f6eca660f62ca660f5ccb660f28d1660f15d1f20f58d1f20f5ec2ff153ae69300'), 'saturating_cast': (96113182, 'f2480f2cc04889c148c1f93f660f28c8f20f5c0d2a018bfaf2480f2cd14821ca4809c24531ff660f57c9660f2ec1b800000000480f43c2660f2e05fbfa8afa48c7c3ffffffff480f46d8e976030000'), 'publication_guard': (96114166, '4885db0f94c04108c70f8519ecffff'), 'affinity_arguments': (96114181, '660f57c0660f29842460010000660f29842450010000660f29842440010000660f29842430010000660f29842420010000660f29842410010000660f29842400010000660f298424f00000004531f6488d9424f0000000be8000000031ffff157f299400'), 'affinity_fallback': (96114281, '85c0741abf54000000ff15782994004883f802b901000000480f4dc8eb59'), 'affinity_bit_loop': (96114311, '31c0eb0f41ffc64883c002483d0004000074434889c148c1e906488b94ccf000000089c183e13e480fa3ca73094183feff741641ffc689c180e13e48d3eaf6c20274c44183feff75bb488d3d31369100ff15435e93004489f1'), 'minimum_and_publication': (96114400, '4839d9480f42d948871d1a689500e92bebffff'), 'once_adapter': (96115360, '50488b07488904244889e7e8a0e6ffff58c3'), 'getter_once_and_cache': (96116160, '534881ec900000008b05e241950085c07515488b052f6195004885c074464881c4900000005bc3c644240f01488d44240f4889442410488d3db3419500488d0dc42e91004c8d05152f9100488d54241031f6ff15d85b9300488b05e96095004885c075ba'), 'getter_fallback': (96116260, '0f57c00f298424800000000f294424700f294424600f294424500f294424400f294424300f294424200f2944241031db488d542410be8000000031ffff158221940085c07424bf54000000ff157b2194004889c14883f802b801000000480f4dc14881c4900000005bc331c0eb1a66666666662e0f1f8400000000004883c002483d0004000074344889c148c1e906488b54cc1089c183e13e480fa3ca730783fbff7423ffc389c180e13e48d3eaf6c20274c983fbff740fffc3ebc089d84881c4900000005bc3488d3d162e9100ff1528569300'), 'ceil_complete': (104794336, '66480f7ec04889c148c1e93481e1ff07000081f932040000774381f9fe030000763c81c101fcffff48baffffffffffff0f0048d3ea4885c2742389c931f64885c0480f48d648be000000000000f0ff48d3fe4801c24821d666480f6ec6c34885c0780b74f8f20f1005638906fac3f20f1005028b06fac3')}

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
    _exact_dict(BODY_SHA, "body sha")
    _exact_pinned(BODY_SHA, "body sha")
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
    if type(starts) not in (list, tuple, set, frozenset):
        raise ValueError("starts must be an exact container")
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
    _exact_int(kind, "kind", 1 << 512, -(1 << 512))
    if type(target) is bool or type(target) is float or (isinstance(target, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(target) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("target must be exact")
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


def extract(image):
    _exact_obj(image, "image")
    bodies, decoded, exceptions = [], {}, {}
    for name, (start, end) in RANGES.items():
        overlap = [f for f in image.fdes if f['start'] < end and start < f['end']]
        require(len(overlap) == 1 and (overlap[0]['start'], overlap[0]['end']) == (start, end), 'complete FDE mismatch')
        no_writers(image, start, end-start)
        frame = overlap[0]; ins = image.decode(start, end); decoded[name] = ins
        text = image.by_name['.text']
        require(text['flags'] & 4 and text['address'] <= start < end <= text['address'] + text['size'], 'body outside executable text')
        row = dict(name=name, start=hex(start), end_exclusive=hex(end), bytes=end-start, sha256=digest(image.read(start,end-start)), instructions=len(ins), role='primary' if name in PRIMARY else 'ceil dependency context')
        for key in ('fde','cie'):
            va=frame[key]; count=4+struct.unpack('<I',image.read(va,4))[0]
            row[key+'_va']=hex(va);row[key+'_hex']=image.read(va,count).hex()
        bodies.append(row)
        exceptions[name]=exception_sites(image,frame,{i.address for i in ins})
    for name,(va,raw) in ANCHORS.items():
        require(image.read(va,len(bytes.fromhex(raw))).hex()==raw,'semantic anchor changed: '+name)
    relative={0x64bcce0:0x5ba9aa0,0x64bcce8:0x5ba8150,0x64e7858:0x63f08e0,0x64df9f0:0x5c87d50}
    imports={0x64ebfe8:'sched_getaffinity',0x64ebff0:'sysconf'}
    bindings=[unique_slot(image,a,8,v)for a,v in relative.items()]+[unique_slot(image,a,6,v)for a,v in imports.items()]
    constants={0x451210:'0000304300003045',0x450170:'00000000000030430000000000003045',0x459360:'000000000000e043',0x458d58:'ffffffffffffef43',0x4592b0:'000000000000f03f',0x459458:'0000000000000080',0x64bccc8:'000000000000000008000000000000000800000000000000'}
    literals={0x93edfa:b'/proc/self/cgroup',0x93ee0b:b'/proc/self/mountinfo',0x93ee1f:b'cpu.max',0x4531b0:b'cpu.cfs_quota_us',0x93ee26:b'cpu.cfs_period_us'}
    for a,h in constants.items():
        raw=bytes.fromhex(h);no_writers(image,a,len(raw));require(image.read(a,len(raw))==raw,'constant or vtable changed')
    for a,raw in literals.items():
        no_writers(image,a,len(raw));require(image.read(a,len(raw))==raw,'literal changed')
    calls=[];references=[]
    for name,insns in decoded.items():
        for ins in insns:
            if ins.mnemonic=='call':
                row={'owner':name,**instruction(ins)};op=ins.operands[0]
                if op.type==X86_OP_IMM:
                    row['target']=hex(op.imm);f=image.owner(op.imm)
                    row['target_fde']=[hex(f['start']),hex(f['end'])]if f else None
                elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                    slot=ins.address+ins.size+op.mem.disp;row['slot']=hex(slot);row['binding']=image.binding(slot)
                else:row['resolution']='register/memory-indirect boundary'
                calls.append(row)
            for op in ins.operands:
                if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                    a=ins.address+ins.size+op.mem.disp
                    references.append({'owner':name,'site':hex(ins.address),'referent':hex(a),'operand_width':op.size,'binding':image.binding(a)})
    globals_={}
    for name,a,size in [('cpu_cache',0x64fff08,8),('once_state',0x64fdfb0,4)]:
        no_writers(image,a,size);globals_[name]={'va':hex(a),'bytes':size,**mapped_data(image,a,size)}
    require(globals_['cpu_cache']['kind']=='writable_PT_LOAD_zero_tail','cache not loader zero tail')
    require(globals_['once_state']['kind']=='file' and globals_['once_state']['hex']=='03000000','once initial file word changed')
    for row in bodies:require(row['sha256']==BODY_SHA[row['name']],'whole body digest changed')
    return dict(target_sha256=SHA256,primary_bytes=sum(b['bytes']for b in bodies if b['name']in PRIMARY),bodies=bodies,instructions={k:[instruction(i)for i in v]for k,v in decoded.items()},exception_tables=exceptions,calls=calls,rip_references=references,selected_bindings=bindings,globals=globals_,constants={hex(a):h for a,h in constants.items()},literals={hex(a):raw.decode()for a,raw in literals.items()},relocations_scanned=len(image.relocations),captured_binary_executed=False,instruction_emulation=False,whole_runtime_equivalence=False)

def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    require(len(data)==105896032 and digest(data)==SHA256,'node115 identity mismatch')
    return extract(Image(data))


def export(binary, output):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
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
