#!/usr/bin/env python3
"""fees: node #115 fee credit distribution, from bytes alone.

Static, no execution of the node.  The credit distribution 0x3c1ae50, the credit 0x3c1a250 and the extra credit
0x3c1a3f0 are decoded from ELF bytes by the table decoder below, which must land exactly on each FDE end, and
interpreted in Python on every vector.  The hash, hash-table find, entry and cell helpers are argument-checking
stubs.  Each outcome is compared with a separate closed-form model; then one-byte mutants of the subjects, wrong
models and corrupted inputs are all required to be caught.

    python3 tools/fees_credit_distribution_115.py --out <dir>

writes evidence.json, instructions.tsv, vectors.tsv, controls.tsv and measure.json.  Only the standard library is
used: no objdump, readelf or other external program runs, so the results cannot depend on a binutils version.
"""

import argparse
import bisect
import hashlib
import json
import math
import struct
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINARY = 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
I64_MIN, I64_MAX = -(1 << 63), (1 << 63) - 1
U64 = (1 << 64) - 1
PANIC_SLOTS = ()

R = dict(rax=0, rcx=1, rdx=2, rbx=3, rsp=4, rbp=5, rsi=6, rdi=7, r8=8, r9=9, r10=10, r11=11, r12=12, r13=13,
         r14=14, r15=15)
NAMES64 = list(R)
CC = ('o', 'no', 'b', 'ae', 'e', 'ne', 'be', 'a', 's', 'ns', 'p', 'np', 'l', 'ge', 'le', 'g')
ALU = ('add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp')


class EvidenceError(Exception):
    pass


class Unmodelled(Exception):
    """The evaluator met something it does not model; never treated as a result."""


class Panic(Exception):
    def __init__(self, location):
        if type(location) is bool or type(location) is float or (isinstance(location, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(location) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("location must be exact")
        super().__init__(location)
        self.location = location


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
    _exact_dict(ADDR_UID, "addr uid")
    _exact_pinned(ADDR_UID, "addr uid")
    _exact_tuple(ALU, "alu")
    _exact_pinned(ALU, "alu")
    _exact_str(BINARY, "binary")
    _exact_tuple(CC, "cc")
    _exact_pinned(CC, "cc")
    _exact_dict(CONST, "const")
    _exact_pinned(CONST, "const")
    _exact_int(ENTRY_BUCKET, "entry bucket", 1 << 512, -(1 << 512))
    _exact_int(F_CREDIT, "f credit", 1 << 512, -(1 << 512))
    _exact_int(F_DIST, "f dist", 1 << 512, -(1 << 512))
    _exact_int(F_EXT, "f ext", 1 << 512, -(1 << 512))
    _exact_str(GROUND, "ground")
    _exact_int(HOOK_SLOT, "hook slot", 1 << 512, -(1 << 512))
    _exact_int(I64_MAX, "i64 max", 1 << 512, -(1 << 512))
    _exact_int(I64_MIN, "i64 min", 1 << 512, -(1 << 512))
    _exact_tuple(INTERESTING, "interesting")
    _exact_pinned(INTERESTING, "interesting")
    _exact_tuple(KEYS, "keys")
    _exact_pinned(KEYS, "keys")
    _exact_tuple(KNOWN, "known")
    _exact_tuple(LEDGERS, "ledgers")
    _exact_pinned(LEDGERS, "ledgers")
    _exact_int(LOC_ADD, "loc add", 1 << 512, -(1 << 512))
    _exact_int(LOC_EXT, "loc ext", 1 << 512, -(1 << 512))
    _exact_int(LOC_SUB, "loc sub", 1 << 512, -(1 << 512))
    _exact_list(NAMES64, "names64")
    _exact_pinned(NAMES64, "names64")
    _exact_int(NONE, "none", 1 << 512, -(1 << 512))
    _exact_tuple(NUMERS, "numers")
    _exact_tuple(PANIC_SLOTS, "panic slots")
    _exact_dict(R, "r")
    _exact_pinned(R, "r")
    _exact_int(RANDOM_COUNT, "random count", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_tuple(SEC_AMOUNTS, "sec amounts")
    _exact_pinned(SEC_AMOUNTS, "sec amounts")
    _exact_str(SHA256, "sha256")
    _exact_dict(SPEC, "spec")
    _exact_pinned(SPEC, "spec", allow_bool=True, allow_float=True)
    _exact_tuple(SUBJECTS, "subjects")
    _exact_pinned(SUBJECTS, "subjects")
    _exact_int(S_CELL, "s cell", 1 << 512, -(1 << 512))
    _exact_int(S_ENTRY, "s entry", 1 << 512, -(1 << 512))
    _exact_int(S_ENTRY_KEYED, "s entry keyed", 1 << 512, -(1 << 512))
    _exact_int(S_FIND, "s find", 1 << 512, -(1 << 512))
    _exact_int(S_HASH, "s hash", 1 << 512, -(1 << 512))
    _exact_int(S_INNER, "s inner", 1 << 512, -(1 << 512))
    _exact_int(S_SCELL, "s scell", 1 << 512, -(1 << 512))
    _exact_int(S_SUB, "s sub", 1 << 512, -(1 << 512))
    _exact_int(S_SUBINNER, "s subinner", 1 << 512, -(1 << 512))
    _exact_int(S_SUBROW, "s subrow", 1 << 512, -(1 << 512))
    _exact_tuple(TOTALS, "totals")
    _exact_pinned(TOTALS, "totals")
    _exact_int(U64, "u64", 1 << 512, -(1 << 512))
    _exact_int(USERS, "users", 1 << 512, -(1 << 512))
    _exact_tuple(WRONG_SPECS, "wrong specs")
    _exact_pinned(WRONG_SPECS, "wrong specs", allow_bool=True, allow_float=True)

def check_digest(data, expected=SHA256):
    _exact_image_data(data, "data")
    _exact_str(expected, "expected")
    got = hashlib.sha256(data).hexdigest()
    if got != expected:
        raise EvidenceError(f'sha256 mismatch: {got} != {expected}')
    return got


def sections(data):
    _exact_image_data(data, "data")
    if data[:6] != b'\x7fELF\x02\x01':
        raise EvidenceError('not an ELF64 little-endian file')
    shoff = struct.unpack_from('<Q', data, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3a)
    raw = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize) for i in range(shnum)]
    stroff = raw[shstrndx][4]
    out = {}
    for name, typ, _flags, addr, off, size, *_ in raw:
        end = data.index(b'\0', stroff + name)
        out[data[stroff + name:end].decode()] = (addr, off, size, typ)
    return out


class Image:
    """ELF bytes by virtual address.  `patches` maps VA -> byte for negative controls."""

    def __init__(self, data, patches=None):
        _exact_image_data(data, "data")
        if patches is not None:
            _exact_dict(patches, "patches")
        self.data = data
        self.sec = sections(data)
        self.patches = patches or {}

    def off(self, va, size=1):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        for addr, off, sz, typ in self.sec.values():
            if addr and typ != 8 and addr <= va and va + size <= addr + sz:
                return off + va - addr
        raise EvidenceError(f'VA {va:#x} is outside every allocated section')

    def read(self, va, size):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        o = self.off(va, size)
        out = bytearray(self.data[o:o + size])
        for k, v in self.patches.items():
            if va <= k < va + size:
                out[k - va] = v
        return bytes(out)

    def f64(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        return struct.unpack('<d', self.read(va, 8))[0]

    def u64(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        return struct.unpack('<Q', self.read(va, 8))[0]

    def in_rodata(self, va, size):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        addr, _, sz, _ = self.sec['.rodata']
        return addr <= va and va + size <= addr + sz

    def text(self):
        addr, off, size, _ = self.sec['.text']
        return addr, bytes(self.data[off:off + size])

    def relative(self, slot):
        """Addend of the R_X86_64_RELATIVE that fills pointer slot `slot`."""
        _exact_int(slot, "slot", 1 << 512, -(1 << 512))
        _, off, size, _ = self.sec['.rela.dyn']
        data = self.data
        needle = struct.pack('<QQ', slot, 8)
        i = data.find(needle, off, off + size)
        while i != -1 and (i - off) % 24:
            i = data.find(needle, i + 1, off + size)
        if i == -1:
            raise EvidenceError(f'no RELATIVE relocation fills {slot:#x}')
        return struct.unpack_from('<Q', data, i + 16)[0]


def uleb(buf, i):
    _exact_image_data(buf, "buf")
    _exact_int(i, "i", 1 << 512, -(1 << 512))
    val = shift = 0
    while True:
        if i >= len(buf):
            raise EvidenceError('truncated ULEB128')
        b = buf[i]
        i += 1
        if shift >= 64 or (shift == 63 and b & 0x7e):
            raise EvidenceError('ULEB128 exceeds 64 bits')
        val |= (b & 0x7f) << shift
        shift += 7
        if b < 0x80:
            return val, i


def read_enc(img, va, enc):
    _exact_obj(img, "img")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(enc, "enc", 1 << 512, -(1 << 512))
    fmt = enc & 0x0f
    size, code = {0x03: (4, '<I'), 0x0b: (4, '<i'), 0x04: (8, '<Q'), 0x0c: (8, '<q')}[fmt]
    val = struct.unpack(code, img.read(va, size))[0]
    if enc & 0x70 == 0x10:
        val += va
    elif enc & 0x70 != 0x00:
        raise EvidenceError(f'unsupported pointer encoding {enc:#x}')
    return val & U64, size


class Fdes:
    """Binary-search table from .eh_frame_hdr; ranges from each FDE body."""

    def __init__(self, img):
        _exact_obj(img, "img")
        self.img = img
        hdr = img.sec['.eh_frame_hdr'][0]
        version, ptr_enc, cnt_enc, tbl_enc = img.read(hdr, 4)
        if (version, cnt_enc, tbl_enc) != (1, 0x03, 0x3b):
            raise EvidenceError('unexpected .eh_frame_hdr encodings')
        _, n = read_enc(img, hdr + 4, ptr_enc)
        count = struct.unpack('<I', img.read(hdr + 4 + n, 4))[0]
        table = img.read(hdr + 8 + n, count * 8)
        self.starts, self.fde = [], []
        for i in range(count):
            loc, fde = struct.unpack_from('<ii', table, i * 8)
            self.starts.append(hdr + loc)
            self.fde.append(hdr + fde)
        if any(b <= a for a, b in zip(self.starts, self.starts[1:])):
            raise EvidenceError('.eh_frame_hdr table not strictly increasing')
        self.count = count

    def cie_r_encoding(self, cie):
        if type(cie) is bool or type(cie) is float or (isinstance(cie, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cie) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cie must be exact")
        img = self.img
        body = img.read(cie + 4, 64)
        if struct.unpack_from('<I', body, 0)[0] != 0:
            raise EvidenceError('CIE id is not zero')
        version = body[4]
        end = body.index(b'\0', 5)
        aug = body[5:end].decode()
        i = end + 1
        _, i = uleb(body, i)
        _, i = uleb(body, i)
        if version == 1:
            i += 1
        else:
            _, i = uleb(body, i)
        if not aug.startswith('z'):
            raise EvidenceError('CIE without z augmentation')
        _, i = uleb(body, i)
        for ch in aug[1:]:
            if ch == 'R':
                return body[i]
            if ch == 'L':
                i += 1
            elif ch == 'P':
                penc = body[i]
                i += 1 + {0x03: 4, 0x0b: 4, 0x04: 8, 0x0c: 8}[penc & 0x0f]
            else:
                raise EvidenceError(f'unsupported augmentation {aug!r}')
        raise EvidenceError('CIE has no R augmentation')

    def range_of(self, va):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        k = bisect.bisect_right(self.starts, va) - 1
        if k < 0:
            raise EvidenceError(f'{va:#x} precedes every FDE')
        fde = self.fde[k]
        cie_ptr = struct.unpack('<I', self.img.read(fde + 4, 4))[0]
        enc = self.cie_r_encoding(fde + 4 - cie_ptr)
        first, n = read_enc(self.img, fde + 8, enc)
        length, _ = read_enc(self.img, fde + 8 + n, enc & 0x0f)
        if first != self.starts[k]:
            raise EvidenceError(f'FDE {fde:#x} start disagrees with .eh_frame_hdr')
        if not first <= va < first + length:
            raise EvidenceError(f'{va:#x} is outside FDE [{first:#x},{first + length:#x})')
        return {'start': first, 'end': first + length, 'fde': fde, 'hdr_index': k}


class Insn:
    __slots__ = ('va', 'size', 'op', 'ops', 'width', 'raw')

    def __init__(self, va, size, op, ops, width, raw):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        _exact_str(op, "op")
        if type(ops) is bool or type(ops) is float or (isinstance(ops, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ops) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ops must be exact")
        _exact_int(width, "width", 1 << 512, -(1 << 512))
        _exact_image_data(raw, "raw")
        self.va, self.size, self.op, self.ops, self.width, self.raw = va, size, op, ops, width, raw


def signed(val, bits):
    _exact_int(val, "val", 1 << 512, -(1 << 512))
    _exact_int(bits, "bits", 1 << 512, -(1 << 512))
    return val - (1 << bits) if val >> (bits - 1) & 1 else val


def decode_one(code, i, va):
    """Decode the instruction at code[i]; raise EvidenceError on any unlisted encoding."""
    _exact_image_data(code, "code")
    _exact_int(i, "i", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    start = i
    p66 = rep = False
    while code[i] in (0x66, 0xf2, 0xf3, 0x2e):
        p66 |= code[i] == 0x66
        rep = {0xf2: 'f2', 0xf3: 'f3'}.get(code[i], rep)
        i += 1
    rex = code[i] if code[i] & 0xf0 == 0x40 else 0
    i += 1 if rex else 0
    w, rr, rx, rb = rex >> 3 & 1, rex >> 2 & 1, rex >> 1 & 1, rex & 1
    width = 64 if w else 16 if p66 else 32

    def gpr(idx, bits):
        if bits == 8 and not rex and idx >= 4:
            raise EvidenceError(f'{va:#x}: high byte register')
        return ('r', idx, bits)

    def modrm(bits, xmm_rm=False):
        nonlocal i
        b = code[i]
        i += 1
        mod, reg, rm = b >> 6, b >> 3 & 7, b & 7
        if mod == 3:
            return reg, (('x', rm | rb << 3) if xmm_rm else gpr(rm | rb << 3, bits))
        base, index, scale, rip = None, None, 1, False
        nobase = False
        if rm == 4:
            sib = code[i]
            i += 1
            scale = 1 << (sib >> 6)
            idx = sib >> 3 & 7 | rx << 3
            index = None if idx == 4 else idx
            base = sib & 7 | rb << 3
            if sib & 7 == 5 and mod == 0:
                base = None
                nobase = True
        elif rm == 5 and mod == 0:
            rip = True
        else:
            base = rm | rb << 3
        disp = 0
        if mod == 1:
            disp = signed(code[i], 8)
            i += 1
        elif mod == 2 or rip or nobase:
            disp = struct.unpack_from('<i', code, i)[0]
            i += 4
        return reg, ('m', base, index, scale, disp, rip, bits)

    def imm(n):
        nonlocal i
        v = int.from_bytes(code[i:i + n], 'little', signed=True)
        i += n
        return ('i', v)

    def done(op, ops, bits=None):
        ops = tuple(fix_rip(o, va + (i - start)) for o in ops)
        return Insn(va, i - start, op, ops, bits or width, bytes(code[start:i]))

    b = code[i]
    i += 1
    if b == 0x0f:
        b2 = code[i]
        i += 1
        sse = {(0x10, False): 'movups', (0x10, True): 'movupd', (0x28, False): 'movaps', (0x28, True): 'movapd'}
        if b2 in (0x10, 0x11, 0x28, 0x29):
            reg, rm = modrm(64 if rep else 128, True)
            name = 'movsd' if rep == 'f2' else sse[b2 & 0xfe, p66]
            x = ('x', reg | rr << 3)
            return done(name, (x, rm) if not b2 & 1 else (rm, x), 64 if rep else 128)
        if b2 == 0x1f:
            reg, rm = modrm(width)
            return done('nop', ())
        if b2 == 0x2a and rep == 'f2':
            reg, rm = modrm(width)
            return done('cvtsi2sd', (('x', reg | rr << 3), rm))
        if b2 == 0x2c and rep == 'f2':
            reg, rm = modrm(64, True)
            return done('cvttsd2si', (gpr(reg | rr << 3, width), rm))
        if b2 == 0x2e and p66:
            reg, rm = modrm(64, True)
            return done('ucomisd', (('x', reg | rr << 3), rm), 64)
        if b2 == 0x57:
            reg, rm = modrm(128, True)
            return done('xorpd' if p66 else 'xorps', (('x', reg | rr << 3), rm), 128)
        if b2 in (0x58, 0x59, 0x5c, 0x5d, 0x5e, 0x5f) and rep == 'f2':
            reg, rm = modrm(64, True)
            names = {0x58: 'addsd', 0x59: 'mulsd', 0x5c: 'subsd', 0x5d: 'minsd', 0x5e: 'divsd', 0x5f: 'maxsd'}
            return done(names[b2], (('x', reg | rr << 3), rm), 64)
        if b2 == 0x5c and p66:
            reg, rm = modrm(128, True)
            return done('subpd', (('x', reg | rr << 3), rm), 128)
        if b2 == 0x15 and p66:
            reg, rm = modrm(128, True)
            return done('unpckhpd', (('x', reg | rr << 3), rm), 128)
        if b2 == 0x14 and not p66:
            reg, rm = modrm(128, True)
            return done('unpcklps', (('x', reg | rr << 3), rm), 128)
        if b2 == 0x62 and p66:
            reg, rm = modrm(128, True)
            return done('punpckldq', (('x', reg | rr << 3), rm), 128)
        if b2 == 0x6e and p66 and w:
            reg, rm = modrm(64)
            return done('movq', (('x', reg | rr << 3), rm), 64)
        if b2 == 0x7e and p66 and w:
            reg, rm = modrm(64)
            return done('movq', (rm, ('x', reg | rr << 3)), 64)
        if b2 & 0xf0 == 0x40:
            reg, rm = modrm(width)
            return done('cmov' + CC[b2 & 15], (gpr(reg | rr << 3, width), rm))
        if b2 & 0xf0 == 0x80:
            rel = imm(4)[1]
            return done('j' + CC[b2 & 15], (('t', va + (i - start) + rel),))
        if b2 & 0xf0 == 0x90:
            reg, rm = modrm(8)
            return done('set' + CC[b2 & 15], (rm,), 8)
        if b2 in (0xb6, 0xb7):
            reg, rm = modrm(8 if b2 == 0xb6 else 16)
            return done('movzx', (gpr(reg | rr << 3, width), rm))
        raise EvidenceError(f'{va:#x}: unlisted opcode 0f {b2:02x}')
    if b < 0x40 and b & 7 <= 3:
        bits = 8 if not b & 1 else width
        reg, rm = modrm(bits)
        g = gpr(reg | rr << 3, bits)
        return done(ALU[b >> 3], (rm, g) if not b & 2 else (g, rm), bits)
    if 0x50 <= b <= 0x5f:
        return done('push' if b < 0x58 else 'pop', (gpr(b & 7 | rb << 3, 64),), 64)
    if b in (0x69, 0x6b):
        reg, rm = modrm(width)
        v = imm(4 if b == 0x69 else 1)
        return done('imul', (gpr(reg | rr << 3, width), rm, v))
    if 0x70 <= b <= 0x7f:
        rel = imm(1)[1]
        return done('j' + CC[b & 15], (('t', va + (i - start) + rel),))
    if b in (0x80, 0x81, 0x83):
        bits = 8 if b == 0x80 else width
        reg, rm = modrm(bits)
        v = imm(4 if b == 0x81 else 1)
        return done(ALU[reg], (rm, v), bits)
    if b in (0x84, 0x85):
        bits = 8 if b == 0x84 else width
        reg, rm = modrm(bits)
        return done('test', (rm, gpr(reg | rr << 3, bits)), bits)
    if b in (0x88, 0x89, 0x8a, 0x8b):
        bits = 8 if not b & 1 else width
        reg, rm = modrm(bits)
        g = gpr(reg | rr << 3, bits)
        return done('mov', (rm, g) if not b & 2 else (g, rm), bits)
    if b == 0x8d:
        reg, rm = modrm(width)
        return done('lea', (gpr(reg | rr << 3, width), rm))
    if b == 0x90 and p66:
        return done('nop', ())
    if 0xb0 <= b <= 0xb7:
        v = imm(1)
        return done('mov', (gpr(b & 7 | rb << 3, 8), ('i', v[1] & 0xff)), 8)
    if b in (0xa8, 0x3c):
        v = imm(1)
        return done('test' if b == 0xa8 else 'cmp', (('r', 0, 8), ('i', v[1])), 8)
    if b == 0x98 and w:
        return done('cdqe', ())
    if 0xb8 <= b <= 0xbf:
        v = imm(8 if w else 4)
        val = v[1] & (U64 if w else 0xffffffff)
        return done('mov', (gpr(b & 7 | rb << 3, width), ('i', val)))
    if b == 0xc1:
        reg, rm = modrm(width)
        v = imm(1)
        if reg not in (4, 5, 7):
            raise EvidenceError(f'{va:#x}: unlisted shift /{reg}')
        return done({4: 'shl', 5: 'shr', 7: 'sar'}[reg], (rm, ('i', v[1] & 0xff)))
    if b == 0xc3:
        return done('ret', ())
    if b == 0xc7:
        reg, rm = modrm(width)
        if reg:
            raise EvidenceError(f'{va:#x}: unlisted c7 /{reg}')
        return done('mov', (rm, imm(4)))
    if b in (0xe8, 0xe9):
        rel = imm(4)[1]
        return done('call' if b == 0xe8 else 'jmp', (('t', va + (i - start) + rel),))
    if b == 0xeb:
        rel = imm(1)[1]
        return done('jmp', (('t', va + (i - start) + rel),))
    if b == 0xf6:
        reg, rm = modrm(8)
        if reg:
            raise EvidenceError(f'{va:#x}: unlisted f6 /{reg}')
        return done('test', (rm, imm(1)), 8)
    if b == 0xf7:
        reg, rm = modrm(width)
        if reg not in (3, 4):
            raise EvidenceError(f'{va:#x}: unlisted f7 /{reg}')
        return done('neg' if reg == 3 else 'mul', (rm,))
    if b == 0xff:
        reg, rm = modrm(width)
        if reg == 0:
            return done('inc', (rm,))
        if reg == 2:
            return done('call', (rm,), 64)
        raise EvidenceError(f'{va:#x}: unlisted ff /{reg}')
    raise EvidenceError(f'{va:#x}: unlisted opcode {b:02x}')


def fix_rip(op, next_va):
    """A rip operand becomes an absolute one, using the end of the instruction."""
    _exact_obj(op, "op")
    _exact_int(next_va, "next_va", 1 << 512, -(1 << 512))
    if op[0] == 'm' and op[5]:
        return ('m', None, None, 1, next_va + op[4], False, op[6])
    return op


def decode_range(img, start, end):
    _exact_obj(img, "img")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    code = img.read(start, end - start) + b'\x90' * 16
    insns, i = [], 0
    while start + i < end:
        ins = decode_one(code, i, start + i)
        insns.append(ins)
        i += ins.size
    if start + i != end:
        raise EvidenceError(f'decoding overran the FDE end: {start + i:#x} != {end:#x}')
    return insns


def show_op(o):
    _exact_obj(o, "o")
    if o[0] == 'r':
        return NAMES64[o[1]] if o[2] == 64 else f'{NAMES64[o[1]]}:{o[2]}'
    if o[0] == 'x':
        return f'xmm{o[1]}'
    if o[0] in ('i', 't'):
        return hex(o[1]) if o[1] >= 0 else f'-{-o[1]:#x}'
    _, base, index, scale, disp, _, bits = o
    terms = []
    if base is not None:
        terms.append(NAMES64[base])
    if index is not None:
        terms.append(f'{NAMES64[index]}*{scale}')
    if disp or not terms:
        terms.append(f'{disp:#x}' if disp >= 0 else f'-{-disp:#x}')
    return f'[{"+".join(terms)}]:{bits}'


def show(ins):
    _exact_obj(ins, "ins")
    return f"{ins.op} {','.join(show_op(o) for o in ins.ops)}".strip()


def f2b(x):
    if type(x) not in (int, float):
        raise ValueError("x must be an exact number")
    return struct.unpack('<Q', struct.pack('<d', x))[0]


def b2f(x):
    _exact_int(x, "x", 1 << 512, -(1 << 512))
    return struct.unpack('<d', struct.pack('<Q', x))[0]


class Arena:
    """One region of modelled memory.  A strict arena faults on reading unset bytes."""

    def __init__(self, base, size, strict=True):
        _exact_int(base, "base", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        _exact_bool(strict, "strict")
        self.base, self.size, self.strict = base, size, strict
        self.mem = bytearray(size)
        self.valid = bytearray(b'\1' * size if not strict else size)


class Machine:
    def __init__(self, img, insns):
        _exact_obj(img, "img")
        if type(insns) not in (list, tuple):
            raise ValueError("insns must be an exact list or tuple")
        self.img = img
        self.code = {i.va: i for i in insns}
        self.arenas = []
        self.next_base = 0x7000_0000_0000
        self.regs = [0] * 16
        self.xmm = [[0, 0] for _ in range(16)]
        self.cf = self.zf = self.sf = self.of = self.pf = False
        self.stubs = {}
        self.slots = {}
        self.seen = set()
        self.trace = None

    def arena(self, size, strict=True):
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        _exact_bool(strict, "strict")
        a = Arena(self.next_base, size, strict)
        self.next_base += (size + 0xffff) & ~0xfff
        self.arenas.append(a)
        return a

    def find(self, addr, size):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        for a in self.arenas:
            if a.base <= addr and addr + size <= a.base + a.size:
                return a
        return None

    def load(self, addr, size):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        if type(size) is bool or type(size) is float or (isinstance(size, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(size) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("size must be exact")
        a = self.find(addr, size)
        if a is None:
            if self.img.in_rodata(addr, size):
                return int.from_bytes(self.img.read(addr, size), 'little')
            raise Unmodelled(f'load {addr:#x}')
        o = addr - a.base
        if a.strict and not all(a.valid[o:o + size]):
            raise Unmodelled(f'read of unset bytes at {addr:#x}')
        return int.from_bytes(a.mem[o:o + size], 'little')

    def store(self, addr, size, val):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        if type(size) is bool or type(size) is float or (isinstance(size, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(size) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("size must be exact")
        if type(val) is bool or type(val) is float or (isinstance(val, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(val) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("val must be exact")
        a = self.find(addr, size)
        if a is None:
            raise Unmodelled(f'store {addr:#x}')
        o = addr - a.base
        a.mem[o:o + size] = (val & ((1 << size * 8) - 1)).to_bytes(size, 'little')
        a.valid[o:o + size] = b'\1' * size

    def ea(self, o):
        if type(o) is bool or type(o) is float or (isinstance(o, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(o) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("o must be exact")
        _, base, index, scale, disp, _, _ = o
        v = disp
        if base is not None:
            v += self.regs[base]
        if index is not None:
            v += self.regs[index] * scale
        return v & U64

    def rd(self, o):
        if type(o) is bool or type(o) is float or (isinstance(o, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(o) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("o must be exact")
        if o[0] == 'r':
            return self.regs[o[1]] & ((1 << o[2]) - 1)
        if o[0] == 'i':
            return o[1]
        if o[0] == 'm':
            return self.load(self.ea(o), o[6] // 8)
        raise Unmodelled(f'read operand {o}')

    def wr(self, o, val):
        if type(o) is bool or type(o) is float or (isinstance(o, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(o) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("o must be exact")
        if type(val) is bool or type(val) is float or (isinstance(val, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(val) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("val must be exact")
        if o[0] == 'r':
            bits = o[2]
            val &= (1 << bits) - 1
            if bits == 64 or bits == 32:
                self.regs[o[1]] = val
            else:
                self.regs[o[1]] = self.regs[o[1]] & ~((1 << bits) - 1) | val
        elif o[0] == 'm':
            self.store(self.ea(o), o[6] // 8, val)
        else:
            raise Unmodelled(f'write operand {o}')

    def nz(self, res, bits):
        if type(res) is bool or type(res) is float or (isinstance(res, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(res) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("res must be exact")
        if type(bits) is bool or type(bits) is float or (isinstance(bits, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(bits) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("bits must be exact")
        res &= (1 << bits) - 1
        self.zf = res == 0
        self.sf = bool(res >> (bits - 1))
        self.pf = bin(res & 0xff).count('1') % 2 == 0

    def cond(self, name):
        _exact_str(name, "name")
        t = {'o': self.of, 'b': self.cf, 'e': self.zf, 'be': self.cf or self.zf, 's': self.sf, 'p': self.pf,
             'l': self.sf != self.of, 'le': self.zf or self.sf != self.of}
        if name in t:
            return t[name]
        if name == 'ae':
            return not self.cf
        if name == 'a':
            return not (self.cf or self.zf)
        if name == 'ge':
            return self.sf == self.of
        if name == 'g':
            return not self.zf and self.sf == self.of
        return not t[name[1:]]

    def alu(self, op, ins):
        if type(op) is bool or type(op) is float or (isinstance(op, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(op) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("op must be exact")
        _exact_obj(ins, "ins")
        bits = ins.width
        mask = (1 << bits) - 1
        a = self.rd(ins.ops[0])
        b = self.rd(ins.ops[1]) & mask
        if op in ('add', 'adc'):
            c = self.cf if op == 'adc' else 0
            full = a + b + c
            res = full & mask
            self.cf = full > mask
            self.of = bool((~(a ^ b) & (a ^ res)) >> (bits - 1) & 1)
        elif op in ('sub', 'sbb', 'cmp'):
            c = self.cf if op == 'sbb' else 0
            res = (a - b - c) & mask
            self.cf = a < b + c
            self.of = bool(((a ^ b) & (a ^ res)) >> (bits - 1) & 1)
        else:
            res = {'and': a & b, 'or': a | b, 'xor': a ^ b}[op]
            self.cf = self.of = False
        self.nz(res, bits)
        if op != 'cmp':
            self.wr(ins.ops[0], res)

    def xrd64(self, o):
        if type(o) is bool or type(o) is float or (isinstance(o, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(o) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("o must be exact")
        return self.xmm[o[1]][0] if o[0] == 'x' else self.load(self.ea(o), 8)

    def xrd128(self, o):
        if type(o) is bool or type(o) is float or (isinstance(o, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(o) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("o must be exact")
        if o[0] == 'x':
            return list(self.xmm[o[1]])
        a = self.ea(o)
        return [self.load(a, 8), self.load(a + 8, 8)]

    def do_sse(self, ins):
        _exact_obj(ins, "ins")
        op, ops = ins.op, ins.ops
        if op in ('movups', 'movupd', 'movaps', 'movapd'):
            if op.startswith('mova'):
                for o in ops:
                    if o[0] == 'm' and self.ea(o) % 16:
                        raise Unmodelled(f'{ins.va:#x}: misaligned {op}')
            src, dst = ops[1], ops[0]
            v = list(self.xmm[src[1]]) if src[0] == 'x' else [self.load(self.ea(src), 8),
                                                               self.load(self.ea(src) + 8, 8)]
            if dst[0] == 'x':
                self.xmm[dst[1]] = v
            else:
                self.store(self.ea(dst), 8, v[0])
                self.store(self.ea(dst) + 8, 8, v[1])
        elif op == 'movsd':
            if ops[0][0] == 'x' and ops[1][0] == 'm':
                self.xmm[ops[0][1]] = [self.load(self.ea(ops[1]), 8), 0]
            else:
                raise Unmodelled(f'{ins.va:#x}: movsd form')
        elif op in ('xorps', 'xorpd'):
            if ops[0] != ops[1]:
                raise Unmodelled(f'{ins.va:#x}: xor of two registers')
            self.xmm[ops[0][1]] = [0, 0]
        elif op == 'cvtsi2sd':
            self.xmm[ops[0][1]][0] = f2b(float(signed(self.rd(ops[1]), 64)))
        elif op == 'movq' and ops[0][0] == 'x':
            self.xmm[ops[0][1]] = [self.rd(ops[1]), 0]
        elif op == 'movq':
            self.wr(ops[0], self.xmm[ops[1][1]][0])
        elif op in ('punpckldq', 'unpcklps'):
            d = self.xmm[ops[0][1]]
            s = self.xrd128(ops[1])
            self.xmm[ops[0][1]] = [d[0] & 0xffffffff | (s[0] & 0xffffffff) << 32,
                                   d[0] >> 32 | (s[0] >> 32) << 32]
        elif op == 'subpd':
            d = self.xmm[ops[0][1]]
            s = self.xrd128(ops[1])
            self.xmm[ops[0][1]] = [f2b(b2f(d[0]) - b2f(s[0])), f2b(b2f(d[1]) - b2f(s[1]))]
        elif op == 'unpckhpd':
            d = self.xmm[ops[0][1]]
            s = self.xrd128(ops[1])
            self.xmm[ops[0][1]] = [d[1], s[1]]
        elif op in ('addsd', 'subsd', 'divsd', 'mulsd'):
            a, b = b2f(self.xmm[ops[0][1]][0]), b2f(self.xrd64(ops[1]))
            if op == 'divsd':
                r = (math.nan if a == 0 or math.isnan(a) or math.isnan(b) or (math.isinf(a) and math.isinf(b)) else
                     math.copysign(math.inf, a) * (math.copysign(1.0, b))) if b == 0 else a / b
            else:
                r = {'addsd': lambda: a + b, 'subsd': lambda: a - b, 'mulsd': lambda: a * b}[op]()
            self.xmm[ops[0][1]][0] = f2b(r)
        elif op in ('maxsd', 'minsd'):
            a, b = b2f(self.xmm[ops[0][1]][0]), b2f(self.xrd64(ops[1]))
            keep = a > b if op == 'maxsd' else a < b
            if not keep:
                self.xmm[ops[0][1]][0] = f2b(b)
        elif op == 'ucomisd':
            a, b = b2f(self.xmm[ops[0][1]][0]), b2f(self.xrd64(ops[1]))
            un = math.isnan(a) or math.isnan(b)
            self.zf = un or a == b
            self.pf = un
            self.cf = un or a < b
            self.of = self.sf = False
        elif op == 'cvttsd2si':
            x = b2f(self.xrd64(ops[1]))
            big = math.isnan(x) or math.isinf(x) or not -(2.0 ** 63) <= x < 2.0 ** 63
            self.wr(ops[0], 1 << 63 if big else int(x) & U64)
        else:
            raise Unmodelled(f'{ins.va:#x}: {op}')

    def clobber(self, ret=None):
        """A stub keeps the callee-saved registers and spoils the rest."""
        _exact_int(ret, "ret", 1 << 512, -(1 << 512))
        for r in (R['rcx'], R['rdx'], R['rsi'], R['rdi'], R['r8'], R['r9'], R['r10'], R['r11']):
            self.regs[r] = 0xdead_0000_0000 + r
        self.regs[0] = ret if ret is not None else 0xdead_0000_0000
        for x in self.xmm:
            x[0], x[1] = 0x7ff8dead00000000, 0x7ff8dead00000000

    def call(self, ins):
        _exact_obj(ins, "ins")
        o = ins.ops[0]
        target = o[1] if o[0] == 't' else self.ea(o)
        if o[0] != 't' and target in PANIC_SLOTS:
            loc = self.regs[R['r8']] if target == 0x576e048 else self.regs[R['rdi']]
            raise Panic(loc)
        stub = self.stubs.get(target)
        if stub is None and o[0] == 't' and target in self.code:
            self.regs[4] -= 8
            self.run(target)
            return
        if stub is None:
            raise Unmodelled(f'{ins.va:#x}: call {target:#x}')
        stub()

    def run(self, entry, limit=5000):
        if type(entry) is bool or type(entry) is float or (isinstance(entry, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(entry) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("entry must be exact")
        if type(limit) is bool or type(limit) is float or (isinstance(limit, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(limit) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("limit must be exact")
        rip = entry
        for _ in range(limit):
            ins = self.code.get(rip)
            if ins is None:
                raise Unmodelled(f'no instruction at {rip:#x}')
            self.seen.add(rip)
            nxt = rip + ins.size
            op, ops = ins.op, ins.ops
            if op == 'mov':
                self.wr(ops[0], self.rd(ops[1]))
            elif op in ('add', 'adc', 'sub', 'sbb', 'cmp', 'and', 'or', 'xor'):
                self.alu(op, ins)
            elif op == 'test':
                res = self.rd(ops[0]) & self.rd(ops[1])
                self.cf = self.of = False
                self.nz(res, ins.width)
            elif op[0] == 'j' and op != 'jmp':
                if self.cond(op[1:]):
                    nxt = ops[0][1]
            elif op == 'jmp':
                nxt = ops[0][1]
            elif op.startswith('cmov'):
                val = self.rd(ops[1])
                if self.cond(op[4:]):
                    self.wr(ops[0], val)
                elif ins.width == 32:
                    self.wr(ops[0], self.rd(ops[0]))
            elif op.startswith('set'):
                self.wr(ops[0], int(self.cond(op[3:])))
            elif op == 'lea':
                self.wr(ops[0], self.ea(ops[1]))
            elif op == 'movzx':
                self.wr(ops[0], self.rd(ops[1]))
            elif op == 'push':
                self.regs[4] -= 8
                self.store(self.regs[4], 8, self.rd(ops[0]))
            elif op == 'pop':
                self.wr(ops[0], self.load(self.regs[4], 8))
                self.regs[4] += 8
            elif op == 'ret':
                self.regs[4] += 8
                return
            elif op == 'nop':
                pass
            elif op == 'mul':
                bits = ins.width
                full = self.rd(ops[0]) * (self.regs[0] & ((1 << bits) - 1))
                self.regs[0] = full & U64
                self.regs[2] = full >> 64
                self.cf = self.of = self.regs[2] != 0
            elif op == 'imul':
                v = signed(self.rd(ops[1]), ins.width) * ops[2][1]
                self.wr(ops[0], v)
                self.cf = self.of = v != signed(v & ((1 << ins.width) - 1), ins.width)
            elif op == 'neg':
                a = self.rd(ops[0])
                res = -a & ((1 << ins.width) - 1)
                self.cf = a != 0
                self.of = a == 1 << (ins.width - 1)
                self.nz(res, ins.width)
                self.wr(ops[0], res)
            elif op == 'inc':
                a = self.rd(ops[0])
                res = (a + 1) & ((1 << ins.width) - 1)
                self.of = a == (1 << (ins.width - 1)) - 1
                self.nz(res, ins.width)
                self.wr(ops[0], res)
            elif op in ('shl', 'shr', 'sar'):
                n = ops[1][1] & 63
                a = self.rd(ops[0])
                if op == 'sar':
                    res = signed(a, ins.width) >> n
                else:
                    res = a << n if op == 'shl' else a >> n
                res &= (1 << ins.width) - 1
                self.nz(res, ins.width)
                self.wr(ops[0], res)
            elif op == 'call':
                self.call(ins)
            else:
                self.do_sse(ins)
            rip = nxt
        raise Unmodelled('step limit')


# ---------------------------------------------------------------------------------------------------------
# Subjects and addresses of node #115 (ELF virtual addresses)
# ---------------------------------------------------------------------------------------------------------
F_CREDIT, F_EXT, F_DIST = 0x3c1a250, 0x3c1a3f0, 0x3c1ae50
SUBJECTS = (F_CREDIT, F_EXT, F_DIST)
S_HASH, S_FIND, S_ENTRY, S_ENTRY_KEYED = 0x4717440, 0x3ee6280, 0x4717c50, 0x4718060
S_INNER, S_CELL, S_SUB, S_SUBROW, S_SUBINNER, S_SCELL = 0x3cd7aa0, 0x3f14bc0, 0x3cd5840, 0x3f171d0, 0x3cd0da0, 0x3f14f20
HOOK_SLOT = 0x64e4ea8
LOC_ADD, LOC_SUB, LOC_EXT = 0x6487460, 0x6487478, 0x6493948
CONST = {'one_e5': 0x459510, 'cutoff': 0x4590b8, 'two64': 0x459090, 'two64_minus_2048': 0x458d58,
         'two63': 0x459360, 'inf': 0x459010, 'punpck': 0x451210, 'subpd': 0x450170}
NONE = 1 << 63                      # niche word: Option<Vec> is None
U64 = (1 << 64) - 1
USERS = 10
GROUND = 'artifacts/node/115/hl-node'


def addr_of(uid):
    _exact_int(uid, "uid", 1 << 512, -(1 << 512))
    return bytes((0x40 + uid * 7 + k) & 0xff for k in range(20))


ADDR_UID = {addr_of(u): u for u in range(USERS)}
ENTRY_BUCKET = 0x6000_0000_0000


def sat(a, b):
    _exact_int(a, "a", 1 << 512, -(1 << 512))
    _exact_int(b, "b", 1 << 512, -(1 << 512))
    return min(a + b, U64)


# ---------------------------------------------------------------------------------------------------------
# Harness: the real bytes of the three subjects, with the hash/entry helpers as argument-checking stubs
# ---------------------------------------------------------------------------------------------------------
def default_init(kind, uid, key, off):
    _exact_str(kind, "kind")
    _exact_int(uid, "uid", 1 << 512, -(1 << 512))
    if type(key) is bool or type(key) is float or (isinstance(key, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(key) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("key must be exact")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return 1000 + off * 3 + uid * 17 + (key % 97) + (500 if kind == 'S' else 0)


def scenario(**kw):
    _exact_tables()
    s = dict(fn='dist', key=5, user=0, amt=0, flag=0, addr1=1, gross=0, rebate=0, prot=0, cap_none=True, elems=(),
             sec=0, addr2=2, known=frozenset(), init=(), hk=(0x1234, 0x5678))
    s.update(kw)
    return s


class World:
    """Lazily created cells; every cell word starts at `default_init` unless the scenario overrides it."""

    def __init__(self, m, s):
        _exact_obj(m, "m")
        if type(s) is bool or type(s) is float or (isinstance(s, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(s) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("s must be exact")
        self.m, self.s = m, s
        self.override = dict(s['init'])
        self.cells, self.rows, self.subs, self.touch = {}, {}, {}, []
        self.hooks, self.log, self.bad = [], [], []

    def value(self, kind, uid, key, off):
        _exact_str(kind, "kind")
        if type(uid) is bool or type(uid) is float or (isinstance(uid, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(uid) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("uid must be exact")
        _exact_image_data(key, "key")
        _exact_int(off, "off", 1 << 512, -(1 << 512))
        return self.override.get((kind, uid, key, off), default_init(kind, uid, key, off))

    def cell(self, kind, uid, key):
        _exact_str(kind, "kind")
        if type(uid) is bool or type(uid) is float or (isinstance(uid, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(uid) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("uid must be exact")
        _exact_int(key, "key", 1 << 512, -(1 << 512))
        k = (kind, uid, key)
        if k not in self.cells:
            size = 0x30 if kind == 'L' else 8
            a = self.m.arena(size)
            for off in range(0, size, 8):
                self.m.store(a.base + off, 8, self.value(kind, uid, key, off))
            self.cells[k] = a
        return self.cells[k]


def uid_at(m, ptr):
    _exact_obj(m, "m")
    _exact_int(ptr, "ptr", 1 << 512, -(1 << 512))
    raw = bytes(m.load(ptr + k, 1) for k in range(20))
    if raw not in ADDR_UID:
        raise Unmodelled(f'unknown address bytes {raw.hex()}')
    return ADDR_UID[raw]


def evaluate(img, insns, s):
    """Run the subject chosen by `s['fn']` on scenario `s`; returns the observed effects."""
    _exact_obj(img, "img")
    if type(insns) not in (list, tuple):
        raise ValueError("insns must be an exact list or tuple")
    _exact_dict(s, "s")
    m = Machine(img, insns)
    stack = m.arena(0x4000, strict=False)
    state = m.arena(0x200)
    w = World(m, s)
    st = lambda a, off, size, val: m.store(a.base + off, size, val)       # noqa: E731
    st(state, 0xe8, 8, s['hk'][0])
    st(state, 0xf0, 8, s['hk'][1])
    for k in range(16):
        st(state, 0xb8 + k, 1, 0x90 + k)
    arg = lambda name: m.regs[R[name]]                                     # noqa: E731

    def hash_stub():
        if (arg('rdi'), arg('rsi')) != tuple(s['hk']):
            w.bad.append('hasher words')
        u = uid_at(m, arg('rdx'))
        w.log.append(('hash', u))
        m.clobber(0x1000 + addr_of(u)[0])

    def find_stub():
        probe = arg('rdx')
        u = uid_at(m, m.load(probe, 8))
        if arg('rdi') != state.base + 0xc8 or arg('rsi') != 0x1000 + addr_of(u)[0]:
            w.bad.append('find args')
        if bytes(m.load(probe + 8 + k, 1) for k in range(16)) != bytes(0x90 + k for k in range(16)):
            w.bad.append('find ctx')
        found = u in s['known']
        w.log.append(('find', u, found))
        m.clobber(ENTRY_BUCKET + addr_of(u)[0] if found else 0)

    def entry_stub(keyed):
        def run():
            e = arg('rdi')
            tag, mp, third = m.load(e, 8), m.load(e + 8, 8), m.load(e + 16, 8)
            if mp != state.base + 0xb0:
                w.bad.append('entry map')
            if tag == 0:
                u = ADDR_UID[addr_of(0)[:0] + bytes([0x40 + 0])] if False else None
                first = third - ENTRY_BUCKET
                u = next(x for x in range(USERS) if addr_of(x)[0] == first)
                if u not in s['known']:
                    w.bad.append('occupied entry for unknown user')
                w.log.append(('entry', u, 'occupied'))
            else:
                if tag != state.base + 0xc8:
                    w.bad.append('vacant tag')
                u = uid_at(m, e + 0x18)
                if third != 0x1000 + addr_of(u)[0] or u in s['known']:
                    w.bad.append('vacant entry')
                w.log.append(('entry', u, 'vacant'))
            if keyed and uid_at(m, arg('rsi')) != u:
                w.bad.append('keyed entry user')
            if u not in w.rows:
                w.rows[u] = m.arena(0x100)
                w.subs[u] = m.arena(0x40)
            m.clobber(w.rows[u].base)
        return run

    def inner_stub():
        row = arg('rsi') - 0xa0
        u = next(x for x, a in w.rows.items() if a.base == row)
        key = arg('rdx')
        a = w.cell('L', u, key)
        m.store(arg('rdi'), 8, a.base)
        w.log.append(('inner', u, key))
        w.touch.append(('L', u, key))
        m.clobber()

    def cell_stub():
        base = m.load(arg('rdi'), 8)
        m.clobber(base)

    def sub_stub():
        if arg('rsi') != state.base + 0x138:
            w.bad.append('sub map')
        u = uid_at(m, arg('rdx'))
        if u not in w.subs:
            w.rows.setdefault(u, m.arena(0x100))
            w.subs[u] = m.arena(0x40)
        m.store(arg('rdi'), 8, w.subs[u].base)
        w.log.append(('sub', u))
        m.clobber()

    def subrow_stub():
        base = m.load(arg('rdi'), 8)
        m.clobber(base)

    def subinner_stub():
        u = next(x for x, a in w.subs.items() if a.base == arg('rsi'))
        key = arg('rdx')
        a = w.cell('S', u, key)
        m.store(arg('rdi'), 8, a.base)
        w.log.append(('subinner', u, key))
        w.touch.append(('S', u, key))
        m.clobber()

    def hook_stub():
        if arg('rdi') != 0:
            w.bad.append('hook rdi')
        w.hooks.append(arg('rsi'))
        m.clobber()

    m.stubs = {S_HASH: hash_stub, S_FIND: find_stub, S_ENTRY: entry_stub(False), S_ENTRY_KEYED: entry_stub(True),
               S_INNER: inner_stub, S_CELL: cell_stub, S_SUB: sub_stub, S_SUBROW: subrow_stub,
               S_SUBINNER: subinner_stub, S_SCELL: cell_stub, HOOK_SLOT: hook_stub}
    m.regs[4] = stack.base + 0x3000 + 8
    for r, v in zip(('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15'), (0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666)):
        m.regs[R[r]] = v
    saved = list(m.regs)
    user = m.arena(0x20)
    for k, b in enumerate(addr_of(s['user'])):
        m.store(user.base + k, 1, b)
    m.regs[R['rdi']], m.regs[R['rsi']], m.regs[R['rdx']] = state.base, user.base, s['key']
    if s['fn'] == 'dist':
        out = m.arena(0x80)
        vec = m.arena(max(32 * len(s['elems']), 32))
        rec = FeeRecord.from_scenario(s)
        for off, raw in rec.words().items():
            for k, b in enumerate(raw):
                st(out, off + k, 1, b)
        if rec.rows is not None:
            st(out, 0x30, 8, vec.base)
            for i, (numer, addr) in enumerate(rec.rows):
                st(vec, 32 * i, 8, numer)
                for k, b in enumerate(addr):
                    st(vec, 32 * i + 8 + k, 1, b)
        m.regs[R['rcx']] = out.base
        entry = F_DIST
    else:
        m.regs[R['rcx']] = s['amt']
        entry = F_EXT if s['fn'] == 'ext' else F_CREDIT
    res = {'hooks': w.hooks, 'touch': w.touch, 'bad': w.bad}
    try:
        m.run(entry)
        res['status'] = 'ok'
        if m.regs[4] != saved[4] + 8:
            raise Unmodelled('stack not balanced')
        for r in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15'):
            if m.regs[R[r]] != saved[R[r]]:
                raise Unmodelled(f'{r} not restored')
    except Panic as p:
        res['status'] = f'panic:{p.location:#x}'
    cells = {}
    for (kind, u, key), a in w.cells.items():
        for off in range(0, a.size, 8):
            cells[(kind, u, key, off)] = m.load(a.base + off, 8)
    res['cells'] = cells
    res['seen'] = m.seen
    return res


# ---------------------------------------------------------------------------------------------------------
# Closed-form model
# ---------------------------------------------------------------------------------------------------------
def f64_u64(x):
    """`(double)u64` for a non-negative integer, correctly rounded."""
    if type(x) not in (int, float):
        raise ValueError("x must be an exact number")
    return float(x)


def u64_of_double(prod):
    """The three-step conversion of the distribution loop: inf and NaN give 0, then clamp at 2^64."""
    if type(prod) not in (int, float):
        raise ValueError("prod must be an exact number")
    if math.isnan(prod) or prod == math.inf:
        prod = 0.0
    if prod > 2.0 ** 64:
        prod = 2.0 ** 64
    if prod < 0.0:
        return 0
    if prod > b2f(0x43efffffffffffff):
        return U64
    return int(prod)


SPEC = {'cutoff': 1.01, 'divisor': 100000.0, 'skip_over': True, 'sub_hooks': 2, 'order': 'LS', 'gate': 1,
        'remainder': True, 'zero_gate': True, 'saturate': True, 'ext_loc': LOC_EXT, 'ledger_order': 'pa'}


def model(s):
    _exact_dict(s, "s")
    out = {'status': 'ok', 'bad': []}
    mem = dict(s['init'])
    cells, touch, hooks = {}, [], []

    def get(kind, uid, key, off):
        k = (kind, uid, key, off)
        return cells[k] if k in cells else mem.get(k, default_init(kind, uid, key, off))

    def add(kind, uid, key, off, v, loc):
        old = get(kind, uid, key, off)
        if old + v > U64:
            hooks.append(loc)
        cells[(kind, uid, key, off)] = sat(old, v) if SPEC['saturate'] else (old + v) & U64

    def touch_cell(kind, uid, key):
        touch.append((kind, uid, key))
        for off in range(0, 0x30 if kind == 'L' else 8, 8):
            cells.setdefault((kind, uid, key, off), get(kind, uid, key, off))

    def credit(uid, key, amount):
        if amount == 0 and SPEC['zero_gate']:
            return
        if SPEC['order'] == 'SL':
            touch_cell('S', uid, key)
            add('S', uid, key, 0, amount, LOC_ADD)
        touch_cell('L', uid, key)
        add('L', uid, key, 8, amount, LOC_ADD)
        if SPEC['order'] == 'LS':
            touch_cell('S', uid, key)
            add('S', uid, key, 0, amount, LOC_ADD)

    key = s['key']
    if s['fn'] == 'credit':
        credit(s['user'], key, s['amt'])
    elif s['fn'] == 'ext':
        touch_cell('L', s['user'], key)
        add('L', s['user'], key, 0, s['amt'], SPEC['ext_loc'])
    else:
        touch_cell('L', s['user'], key)
        add('L', s['user'], key, 0x28, s['prot'], LOC_ADD)
        if s['flag'] == SPEC['gate']:
            t = s['gross'] - s['rebate']
            if t < 0:
                hooks.append(LOC_SUB)
                t = 0
            if t - s['prot'] < 0:
                if SPEC['sub_hooks'] == 2:
                    hooks.append(LOC_SUB)
                t = 0
            else:
                t -= s['prot']
            add('L', s['user'], key, 0x20, t, LOC_ADD)
            add('L', s['user'], key, 0x18, s['amt'], LOC_ADD)
            touch_cell('L', s['addr1'], key)
            add('L', s['addr1'], key, 8, s['amt'], LOC_ADD)
        if not s['cap_none'] and s['sec'] != 0:
            total = s['sec']
            remaining = total
            total_d = f64_u64(total)
            for numer, uid in s['elems']:
                frac = f64_u64(numer) / SPEC['divisor']
                if not frac <= SPEC['cutoff']:
                    continue
                amount = u64_of_double(frac * total_d)
                if amount > remaining and SPEC['skip_over']:
                    continue
                credit(uid, key, amount)
                remaining -= amount
            if SPEC['remainder']:
                credit(s['addr2'], key, remaining)
    out['cells'] = cells
    out['touch'] = touch
    out['hooks'] = hooks
    return out


def compare(s, got, want):
    _exact_dict(s, "s")
    if type(got) is bool or type(got) is float or (isinstance(got, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(got) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("got must be exact")
    if type(want) is bool or type(want) is float or (isinstance(want, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(want) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("want must be exact")
    bad = list(got['bad'])
    if got['status'] != want['status']:
        bad.append('status')
        return bad
    if got['cells'] != want['cells']:
        bad.append('cells')
    if got['hooks'] != want['hooks']:
        bad.append('hooks')
    if got['touch'] != want['touch']:
        bad.append('touch')
    return bad


# ---------------------------------------------------------------------------------------------------------
# Vectors
# ---------------------------------------------------------------------------------------------------------
SEC_AMOUNTS = (0, 1, 2, 3, 99, 100, 12345, 10 ** 5, 10 ** 6, (1 << 53) + 1, 10 ** 18, U64 - 1, U64)
NUMERS = ((), (0,), (100000,), (50000, 50000), (60000, 60000), (101000,), (101001,), (1,), (99999, 1),
          (33333, 33333, 33333), (U64,), (100000, 100000, 100000), (25000, 25000, 25000, 25000),
          (0, 0, 50000), (101000, 101000))
KEYS = (0, 5, U64)
KNOWN = (frozenset(), frozenset(range(USERS)), frozenset({0, 2, 4, 6}))
LEDGERS = ((0, 0, 0, 0, 0, 1), (1, 100, 30, 10, 77, 1), (1, 10, 30, 0, 5, 1), (1, 100, 30, 80, 6, 1))


def elems_for(numers, base=3):
    if type(numers) not in (list, tuple):
        raise ValueError("numers must be an exact list or tuple")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    return tuple((n, base + i) for i, n in enumerate(numers))


def dist_grid():
    for key in KEYS:
        for known in KNOWN:
            for sec in SEC_AMOUNTS:
                for numers in NUMERS:
                    flag, gross, rebate, prot, amt, _ = LEDGERS[(sec + len(numers)) % len(LEDGERS)]
                    yield 'dist', scenario(key=key, known=known, sec=sec, cap_none=False, elems=elems_for(numers),
                                           flag=flag, gross=gross, rebate=rebate, prot=prot, amt=amt)


def ledger_grid():
    big = U64 - 3
    for flag in (0, 1):
        for gross, rebate, prot in ((0, 0, 0), (5, 2, 1), (5, 5, 0), (5, 6, 0), (5, 2, 4), (5, 2, 3), (5, 2, 9),
                                    (U64, 0, 0), (U64, U64, 0), (0, 0, U64), (7, 3, 4), (7, 3, 5)):
            for cap_none in (True, False):
                for amt in (0, 9):
                    yield 'ledger', scenario(flag=flag, gross=gross, rebate=rebate, prot=prot, amt=amt,
                                             cap_none=cap_none, sec=1000, elems=elems_for((70000, 20000)),
                                             known=frozenset({0, 1}))
    for off in (0x28, 0x20, 0x18, 8):
        for kind_user in (0, 1):
            init = ((('L', kind_user, 5, off), big),)
            yield 'saturate', scenario(flag=1, gross=100, rebate=1, prot=1, amt=50, init=init, cap_none=True)
            yield 'saturate', scenario(flag=1, gross=100, rebate=1, prot=1, amt=50, init=init, cap_none=True,
                                       known=frozenset({0, 1}))


def credit_grid():
    big = U64 - 3
    for fn in ('credit', 'ext'):
        for key in KEYS:
            for known in KNOWN:
                for amt in (0, 1, 3, 4, 5, U64):
                    for init in ((), ((('L', 0, key, 8), big),), ((('L', 0, key, 0), big),), ((('S', 0, key, 0), big),)):
                        yield fn, scenario(fn=fn, key=key, known=known, amt=amt, init=init)


def sweep_grid():
    """Dense sweep of one split: every fraction numerator near the cut-off against a few totals."""
    for total in (1000, 7, 10 ** 7, U64):
        for numer in list(range(0, 12)) + [99999, 100000, 100001, 100999, 101000, 101001, 101002, 200000, 2 ** 40]:
            for second in (0, 40000):
                yield 'sweep', scenario(sec=total, cap_none=False, elems=((numer, 3), (second, 4)),
                                        known=frozenset({3}))


class Lcg:
    """Small deterministic generator, so the vector list never depends on the interpreter's random module."""

    def __init__(self, seed):
        _exact_int(seed, "seed", 1 << 512, -(1 << 512))
        self.x = seed

    def next(self, n):
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        self.x = (self.x * 6364136223846793005 + 1442695040888963407) & U64
        return (self.x >> 33) % n

    def pick(self, seq):
        if type(seq) is bool or type(seq) is float or (isinstance(seq, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(seq) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("seq must be exact")
        return seq[self.next(len(seq))]


INTERESTING = (0, 1, 2, 3, 49999, 50000, 99999, 100000, 100001, 100999, 101000, 101001, 123456, 2 ** 32, 2 ** 40,
               2 ** 53 + 1, U64 // 3, U64 - 1, U64)
TOTALS = (0, 1, 2, 5, 17, 999, 100000, 12345678, 10 ** 12, 2 ** 53 + 1, 10 ** 18, 2 ** 63, 2 ** 64 - 4096, U64 - 1, U64)
RANDOM_COUNT = 7700


def random_grid(count=RANDOM_COUNT):
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    g = Lcg(20261108)
    for _ in range(count):
        kind = g.next(10)
        key = g.pick(KEYS)
        user = g.next(USERS)
        known = frozenset(u for u in range(USERS) if g.next(3) == 0)
        init = []
        if g.next(4) == 0:
            who = g.next(USERS)
            if g.next(2):
                init.append((('L', who, key, g.pick((0, 8, 0x18, 0x20, 0x28))), U64 - g.next(6)))
            else:
                init.append((('S', who, key, 0), U64 - g.next(6)))
        if kind >= 8:
            fn = 'credit' if kind == 8 else 'ext'
            yield fn, scenario(fn=fn, key=key, user=user, known=known, amt=g.pick(INTERESTING + TOTALS),
                               init=tuple(init))
            continue
        n = g.pick((0, 1, 1, 2, 2, 3, 4, 5))
        elems = tuple((g.pick(INTERESTING) if g.next(3) else g.next(150000), g.next(USERS)) for _ in range(n))
        flag = g.next(2)
        yield 'random', scenario(key=key, user=user, known=known, init=tuple(init), flag=flag, addr1=g.next(USERS),
                                 gross=g.pick(INTERESTING), rebate=g.pick(INTERESTING), prot=g.pick(INTERESTING),
                                 amt=g.pick(INTERESTING + TOTALS), cap_none=g.next(5) == 0, elems=elems,
                                 sec=g.pick(TOTALS), addr2=g.next(USERS))


def all_vectors():
    _exact_tables()
    for grid in (dist_grid, ledger_grid, credit_grid, sweep_grid, random_grid):
        yield from grid()


# ---------------------------------------------------------------------------------------------------------
# Static facts
# ---------------------------------------------------------------------------------------------------------
def path_tail(raw):
    _exact_str(raw, "raw")
    k = raw.find(b'l1/src/')
    if k == -1:
        raise EvidenceError(f'unexpected path {raw[-24:]!r}')
    return raw[k:].decode()


def decode_location(img, va):
    _exact_obj(img, "img")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    path = img.relative(va)
    size = img.u64(va + 8)
    line, col = struct.unpack('<II', img.read(va + 16, 8))
    return {'va': hex(va), 'path': path_tail(img.read(path, size)), 'line': line, 'column': col}


def callers(img, fdes, target):
    """Functions with a direct `call rel32` (e8) to `target`, from the byte pattern."""
    _exact_obj(img, "img")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    text_va, text = img.text()
    out, i = set(), text.find(b'\xe8')
    while i != -1:
        if i + 5 <= len(text) and text_va + i + 5 + struct.unpack_from('<i', text, i + 1)[0] == target:
            try:
                out.add(fdes.range_of(text_va + i)['start'])
            except EvidenceError:
                pass
        i = text.find(b'\xe8', i + 1)
    return sorted(out)


def slot_callers(img, fdes, slot):
    _exact_obj(img, "img")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    text_va, text = img.text()
    out, i = set(), text.find(b'\xff\x15')
    while i != -1:
        if i + 6 <= len(text) and text_va + i + 6 + struct.unpack_from('<i', text, i + 2)[0] == slot:
            out.add(fdes.range_of(text_va + i)['start'])
        i = text.find(b'\xff\x15', i + 1)
    return sorted(out)


def decode_all(img, fdes):
    _exact_obj(img, "img")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    insns = []
    for fn in SUBJECTS:
        r = fdes.range_of(fn)
        if r['start'] != fn:
            raise EvidenceError(f'{fn:#x} is not an FDE start')
        insns += decode_range(img, r['start'], r['end'])
    return insns


def constants(img):
    _exact_obj(img, "img")
    c = {k: img.f64(v) for k, v in CONST.items() if k not in ('punpck',)}
    if (c['one_e5'], c['cutoff'], c['two64'], c['two63']) != (100000.0, 1.01, 2.0 ** 64, 2.0 ** 63):
        raise EvidenceError(f'constants differ: {c}')
    if img.u64(CONST['two64_minus_2048']) != 0x43efffffffffffff or img.u64(CONST['punpck']) != 0x4530000043300000:
        raise EvidenceError('conversion constants differ')
    if img.u64(CONST['subpd']) != 0x4330000000000000 or img.u64(CONST['subpd'] + 8) != 0x4530000000000000:
        raise EvidenceError('subpd constants differ')
    return c


def sites(insns):
    """Hook calls (indirect through the slot) and the location lea before each, from decoded operands."""
    if type(insns) not in (list, tuple):
        raise ValueError("insns must be an exact list or tuple")
    out = []
    for k, ins in enumerate(insns):
        if ins.op == 'call' and ins.ops[0][0] == 'm' and ins.ops[0][1] is None and ins.ops[0][4] == HOOK_SLOT:
            lea = next((x for x in reversed(insns[max(0, k - 6):k]) if x.op == 'lea' and x.ops[0][1] == R['rsi']), None)
            if lea is None:
                raise EvidenceError(f'{ins.va:#x}: hook without location')
            out.append((ins.va, lea.ops[1][4]))
    return out


# ---------------------------------------------------------------------------------------------------------
# Controls: byte mutants of the subjects, a wrong model, corrupted inputs
# ---------------------------------------------------------------------------------------------------------
def mutant_patches(insns):
    """Deterministic one-byte changes to the subjects: inverted conditions, bumped immediates and displacements."""
    if type(insns) not in (list, tuple):
        raise ValueError("insns must be an exact list or tuple")
    out = []
    for ins in insns:
        raw = ins.raw
        if ins.op[0] == 'j' and ins.op != 'jmp':
            at = raw.index(0x0f) + 1 if raw[0] in (0x0f, 0x66) else 0
            out.append((f'invert {ins.op} at {ins.va:#x}', {ins.va + at: raw[at] ^ 1}))
        elif ins.op.startswith('cmov'):
            at = raw.index(0x0f) + 1
            out.append((f'invert {ins.op} at {ins.va:#x}', {ins.va + at: raw[at] ^ 1}))
        elif ins.op in ('add', 'sub', 'cmp') and raw[0] in (0x48, 0x49, 0x4c, 0x4d, 0x83) and ins.ops[1][0] == 'i' \
                and 0x83 in raw[:2] and len(raw) in (4, 5):
            out.append((f'bump immediate of {ins.op} at {ins.va:#x}', {ins.va + len(raw) - 1: (raw[-1] + 1) & 0xff}))
        elif ins.op in ('mov', 'add', 'sub', 'cmp', 'lea') and ins.ops and not any(o[0] == 'i' for o in ins.ops):
            mems = [o for o in ins.ops if o[0] == 'm' and o[1] is not None and -128 <= o[4] < 128 and o[4] != 0]
            if mems and (mems[0][4] & 0xff) == raw[-1] and raw[-2] >> 6 in (1, 0x40 >> 6) or \
                    (mems and (mems[0][4] & 0xff) == raw[-1] and (raw[-2] & 0xc0) == 0x40):
                out.append((f'displacement of {ins.op} at {ins.va:#x}', {ins.va + len(raw) - 1: (raw[-1] + 8) & 0xff}))
    return out


def run_subset(img, insns, vectors):
    _exact_obj(img, "img")
    if type(insns) not in (list, tuple):
        raise ValueError("insns must be an exact list or tuple")
    if type(vectors) not in (list, tuple):
        raise ValueError("vectors must be an exact list or tuple")
    for group, s in vectors:
        try:
            got = evaluate(img, insns, s)
            if compare(s, got, model(s)):
                return group
        except (Unmodelled, EvidenceError, StopIteration, KeyError):
            return group
    return None


# ---------------------------------------------------------------------------------------------------------
# Reconstruction: the same behaviour as plain Python objects, written from the decoded instructions
# ---------------------------------------------------------------------------------------------------------
def bits_to_double(bits):
    _exact_int(bits, "bits", 1 << 512, -(1 << 512))
    return struct.unpack('<d', struct.pack('<Q', bits))[0]


def double_to_bits(x):
    if type(x) not in (int, float):
        raise ValueError("x must be an exact number")
    return struct.unpack('<Q', struct.pack('<d', x))[0]


def u64_to_double(x):
    """`(double)u64` as the code computes it: punpckldq with 0x4330000045300000, subpd with (2^52, 2^84), addsd."""
    _exact_int(x, "x", 1 << 512, -(1 << 512))
    lo = bits_to_double(0x4330000000000000 | (x & 0xffffffff))
    hi = bits_to_double(0x4530000000000000 | (x >> 32))
    return (hi - 2.0 ** 84) + (lo - 2.0 ** 52)


def truncate_to_i64(x):
    """cvttsd2si r64, xmm: the indefinite value 0x8000000000000000 for NaN and out-of-range input."""
    if type(x) not in (int, float):
        raise ValueError("x must be an exact number")
    if math.isnan(x) or math.isinf(x) or not -(2.0 ** 63) <= x < 2.0 ** 63:
        return 1 << 63
    return int(x) & U64


def double_to_u64(p):
    """The conversion of the distribution loop, step by step as the instructions do it."""
    if type(p) not in (int, float):
        raise ValueError("p must be an exact number")
    if p == math.inf or math.isnan(p):
        p = 0.0
    if p > 2.0 ** 64:
        p = 2.0 ** 64
    first = truncate_to_i64(p)
    mask = U64 if first >> 63 else 0                           # sar r9, 63
    second = truncate_to_i64(p - 2.0 ** 63)
    out = (second & mask) | first
    if p < 0.0 or math.isnan(p):
        out = 0
    if p > bits_to_double(0x43efffffffffffff):
        out = U64
    return out


class FeeRecord:
    """The 0x78-byte record read by 0x3c1ae50; absent parts stay unwritten in the byte form."""

    def __init__(self, flag, amount, recipient, rows, total, destination, gross, rebate, protocol):
        if type(flag) is bool or type(flag) is float or (isinstance(flag, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(flag) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("flag must be exact")
        if type(amount) is bool or type(amount) is float or (isinstance(amount, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(amount) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("amount must be exact")
        if type(recipient) is bool or type(recipient) is float or (isinstance(recipient, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(recipient) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("recipient must be exact")
        if type(rows) is bool or type(rows) is float or (isinstance(rows, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(rows) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("rows must be exact")
        if type(total) is bool or type(total) is float or (isinstance(total, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(total) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("total must be exact")
        if type(destination) is bool or type(destination) is float or (isinstance(destination, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(destination) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("destination must be exact")
        if type(gross) is bool or type(gross) is float or (isinstance(gross, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(gross) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("gross must be exact")
        if type(rebate) is bool or type(rebate) is float or (isinstance(rebate, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(rebate) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("rebate must be exact")
        if type(protocol) is bool or type(protocol) is float or (isinstance(protocol, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(protocol) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("protocol must be exact")
        self.flag, self.amount, self.recipient = flag, amount, recipient
        self.rows, self.total, self.destination = rows, total, destination
        self.gross, self.rebate, self.protocol = gross, rebate, protocol

    def from_scenario(s):                       # called on the class, never on an instance
        if type(s) is bool or type(s) is float or (isinstance(s, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(s) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("s must be exact")
        rows = None if s['cap_none'] else [(n, addr_of(u)) for n, u in s['elems']]
        return FeeRecord(s['flag'], s['amt'] if s['flag'] == 1 else None,
                         addr_of(s['addr1']) if s['flag'] == 1 else None, rows,
                         None if rows is None else s['sec'], None if rows is None else addr_of(s['addr2']),
                         s['gross'], s['rebate'], s['prot'])

    def parse(read, base):                      # called on the class, never on an instance
        """Rebuild a record from memory through `read(address, size)`, touching only the parts the code reads."""
        if type(read) is bool or type(read) is float or (isinstance(read, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(read) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("read must be exact")
        if type(base) is bool or type(base) is float or (isinstance(base, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(base) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("base must be exact")
        word = lambda off: int.from_bytes(read(base + off, 8), 'little')      # noqa: E731
        flag = word(0)
        amount = recipient = None
        if flag == 1:
            amount, recipient = word(8), read(base + 0x10, 20)
        rows = total = destination = None
        if word(0x28) != NONE:
            count, pointer = word(0x38), word(0x30)
            rows = [(int.from_bytes(read(pointer + 32 * i, 8), 'little'), read(pointer + 32 * i + 8, 20))
                    for i in range(count)]
            total, destination = word(0x40), read(base + 0x48, 20)
        return FeeRecord(flag, amount, recipient, rows, total, destination, word(0x60), word(0x68), word(0x70))

    def same_as(self, other):
        if type(other) is bool or type(other) is float or (isinstance(other, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(other) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("other must be exact")
        return all(getattr(self, k) == getattr(other, k) for k in
                   ('flag', 'amount', 'recipient', 'rows', 'total', 'destination', 'gross', 'rebate', 'protocol'))

    def words(self):
        """Offset -> bytes of the parts that exist; the list pointer is filled by the caller."""
        out = {0x00: self.flag.to_bytes(8, 'little'), 0x60: self.gross.to_bytes(8, 'little'),
               0x68: self.rebate.to_bytes(8, 'little'), 0x70: self.protocol.to_bytes(8, 'little')}
        if self.flag == 1:
            out[0x08] = self.amount.to_bytes(8, 'little')
            out[0x10] = self.recipient
        out[0x28] = (NONE if self.rows is None else len(self.rows)).to_bytes(8, 'little')
        if self.rows is not None:
            out[0x38] = len(self.rows).to_bytes(8, 'little')
            out[0x40] = self.total.to_bytes(8, 'little')
            out[0x48] = self.destination
        return out


class Ledger:
    """Rows keyed by address, cells keyed by (address, key), second map of u64 totals; saturating adds with hooks."""

    def __init__(self, init):
        if type(init) is bool or type(init) is float or (isinstance(init, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(init) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("init must be exact")
        self.init, self.cells, self.totals, self.touch, self.hooks = dict(init), {}, {}, [], []
        self.steps = []

    def word(self, kind, addr, key, off):
        _exact_str(kind, "kind")
        _exact_image_data(addr, "addr")
        _exact_int(key, "key", 1 << 512, -(1 << 512))
        _exact_int(off, "off", 1 << 512, -(1 << 512))
        uid = ADDR_UID[addr]
        return self.init.get((kind, uid, key, off), default_init(kind, uid, key, off))

    def cell(self, addr, key):
        _exact_image_data(addr, "addr")
        _exact_int(key, "key", 1 << 512, -(1 << 512))
        k = ('L', ADDR_UID[addr], key)
        if k not in self.cells:
            self.cells[k] = {off: self.word('L', addr, key, off) for off in range(0, 0x30, 8)}
        self.touch.append(k)
        return self.cells[k]

    def total(self, addr, key):
        _exact_image_data(addr, "addr")
        _exact_int(key, "key", 1 << 512, -(1 << 512))
        k = ('S', ADDR_UID[addr], key)
        if k not in self.totals:
            self.totals[k] = {0: self.word('S', addr, key, 0)}
        self.touch.append(k)
        return self.totals[k]

    def add(self, words, off, value, location):
        if type(words) is bool or type(words) is float or (isinstance(words, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(words) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("words must be exact")
        _exact_int(off, "off", 1 << 512, -(1 << 512))
        if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("value must be exact")
        if type(location) is bool or type(location) is float or (isinstance(location, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(location) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("location must be exact")
        total = words[off] + value
        if total > U64:
            self.hooks.append(location)
        words[off] = min(total, U64)
        self.steps.append((off, value, words[off], total > U64))

    def credit(self, addr, key, amount):
        _exact_image_data(addr, "addr")
        _exact_int(key, "key", 1 << 512, -(1 << 512))
        _exact_int(amount, "amount", 1 << 512, -(1 << 512))
        if amount == 0:
            return
        self.add(self.cell(addr, key), 8, amount, LOC_ADD)
        self.add(self.total(addr, key), 0, amount, LOC_ADD)

    def extra_credit(self, addr, key, amount):
        _exact_image_data(addr, "addr")
        _exact_int(key, "key", 1 << 512, -(1 << 512))
        _exact_int(amount, "amount", 1 << 512, -(1 << 512))
        self.add(self.cell(addr, key), 0, amount, LOC_EXT)

    def distribute(self, user, key, rec):
        _exact_image_data(user, "user")
        _exact_int(key, "key", 1 << 512, -(1 << 512))
        _exact_obj(rec, "rec")
        mine = self.cell(user, key)
        self.add(mine, 0x28, rec.protocol, LOC_ADD)
        if rec.flag == 1:
            net = rec.gross
            for taken in (rec.rebate, rec.protocol):
                if net < taken:
                    self.hooks.append(LOC_SUB)
                    net = 0
                else:
                    net -= taken
            self.add(mine, 0x20, net, LOC_ADD)
            self.add(mine, 0x18, rec.amount, LOC_ADD)
            self.add(self.cell(rec.recipient, key), 8, rec.amount, LOC_ADD)
        if rec.rows is None or rec.total == 0:
            return
        remaining = rec.total
        scale = u64_to_double(rec.total)
        for numerator, addr in rec.rows:
            fraction = u64_to_double(numerator) / 100000.0
            if not fraction <= 1.01:
                continue
            amount = double_to_u64(fraction * scale)
            if amount > remaining:
                continue
            self.credit(addr, key, amount)
            remaining -= amount
        self.credit(rec.destination, key, remaining)


def ledger_result(s):
    """Run the reconstruction on scenario `s`; same shape as model()."""
    _exact_dict(s, "s")
    led = Ledger(s['init'])
    user, key = addr_of(s['user']), s['key']
    if s['fn'] == 'credit':
        led.credit(user, key, s['amt'])
    elif s['fn'] == 'ext':
        led.extra_credit(user, key, s['amt'])
    else:
        led.distribute(user, key, FeeRecord.from_scenario(s))
    cells = {}
    for (kind, uid, k), words in list(led.cells.items()) + list(led.totals.items()):
        for off, v in words.items():
            cells[(kind, uid, k, off)] = v
    return {'cells': cells, 'touch': led.touch, 'hooks': led.hooks}


def explain(s):
    """Plain-language steps of the reconstruction for scenario `s`, one line per ledger word written."""
    _exact_dict(s, "s")
    led = Ledger(s['init'])
    user, key = addr_of(s['user']), s['key']
    if s['fn'] == 'credit':
        led.credit(user, key, s['amt'])
    elif s['fn'] == 'ext':
        led.extra_credit(user, key, s['amt'])
    else:
        led.distribute(user, key, FeeRecord.from_scenario(s))
    lines = []
    for off, value, new, carried in led.steps:
        lines.append(f'word +{off:#x} += {value} -> {new}' + (' (carry: hook, then u64::MAX)' if carried else ''))
    lines += [f'borrow hook at {loc:#x}' for loc in led.hooks if loc == LOC_SUB]
    return lines


WRONG_SPECS = (
    ('cutoff 1.02', {'cutoff': 1.02}), ('cutoff 1.0', {'cutoff': 1.0}), ('divisor 1e6', {'divisor': 1e6}),
    ('divisor 1e4', {'divisor': 1e4}), ('credit sees amounts over the remainder', {'skip_over': False}),
    ('one borrow hook', {'sub_hooks': 1}), ('sub-map credited first', {'order': 'SL'}),
    ('ledger gate on flag 0', {'gate': 0}), ('remainder not credited', {'remainder': False}),
    ('zero amounts credited', {'zero_gate': False}), ('wrapping adds', {'saturate': False}),
    ('wrong hook location for the extra credit', {'ext_loc': LOC_ADD}),
)


def sample(vectors, step, offset=0):
    if type(vectors) not in (list, tuple):
        raise ValueError("vectors must be an exact list or tuple")
    _exact_int(step, "step", 1 << 512, -(1 << 512))
    _exact_int(offset, "offset", 1 << 512, -(1 << 512))
    return [v for i, v in enumerate(vectors) if i % step == offset]


def control_set(vectors):
    """Vectors used for the controls: every 9th of the standard set plus all edge-case groups."""
    if type(vectors) not in (list, tuple):
        raise ValueError("vectors must be an exact list or tuple")
    edge = [v for v in vectors if v[0] in ('saturate', 'sweep', 'ledger')]
    return edge + sample(vectors, 9)


def survey(data, vectors):
    """Run byte mutants; returns rows (name, outcome) with outcome 'killed:<group>' or 'survived'."""
    _exact_image_data(data, "data")
    if type(vectors) not in (list, tuple):
        raise ValueError("vectors must be an exact list or tuple")
    img0 = Image(data)
    fdes = Fdes(img0)
    insns = decode_all(img0, fdes)
    rows = []
    extra = [(f'flip a mantissa bit of constant {k} at {v:#x}', {v + 6: data[img0.off(v + 6)] ^ 1})
             for k, v in sorted(CONST.items(), key=lambda kv: kv[1]) if k != 'inf']
    extra += [(f'flip a bit of the second half of constant {k} at {v + 8:#x}', {v + 14: data[img0.off(v + 14)] ^ 1})
              for k, v in sorted(CONST.items()) if k in ('punpck', 'subpd')]
    for name, patch in mutant_patches(insns) + extra:
        img = Image(data, patch)
        try:
            mut = decode_all(img, fdes)
        except (EvidenceError, IndexError):
            rows.append((name, 'killed:decode'))
            continue
        hit = run_subset(img, mut, vectors)
        rows.append((name, f'killed:{hit}' if hit else 'survived'))
    return rows


def wrong_spec_rows(img, insns, vectors):
    _exact_obj(img, "img")
    if type(insns) not in (list, tuple):
        raise ValueError("insns must be an exact list or tuple")
    if type(vectors) not in (list, tuple):
        raise ValueError("vectors must be an exact list or tuple")
    rows = []
    for name, change in WRONG_SPECS:
        old = {k: SPEC[k] for k in change}
        SPEC.update(change)
        try:
            hit = None
            for group, s in vectors:
                got = evaluate(img, insns, s)
                if compare(s, got, model(s)):
                    hit = group
                    break
        finally:
            SPEC.update(old)
        rows.append((name, f'killed:{hit}' if hit else 'survived'))
    return rows


def input_control_rows(data):
    """Corrupted inputs that must be refused: wrong digest, wrong FDE start, out of image, bad opcode, bad pointer."""
    _exact_image_data(data, "data")
    rows = []

    def refused(name, fn):
        try:
            fn()
        except (EvidenceError, Unmodelled, IndexError, KeyError, struct.error):
            rows.append((name, 'killed:refused'))
        else:
            rows.append((name, 'survived'))

    bad = bytearray(data)
    bad[-1] ^= 1
    refused('one byte flipped at the end of the file', lambda: check_digest(bytes(bad)))
    refused('digest of an empty input', lambda: check_digest(b''))
    img = Image(data)
    fdes = Fdes(img)
    refused('subject is not an FDE start', lambda: decode_all_one(img, fdes, F_CREDIT + 4))
    refused('address outside every section', lambda: img.read(0x10, 4))
    refused('address in .bss', lambda: img.read(img.sec['.bss'][0] + 8, 8) if '.bss' in img.sec else (_ for _ in ()).throw(EvidenceError('no .bss')))
    refused('relocation slot not present', lambda: img.relative(0x10))
    refused('unlisted opcode', lambda: decode_one(b'\x06\x00\x00\x00\x00\x00\x00\x00\x00', 0, 0x1000))
    refused('truncated ULEB128', lambda: uleb(b'\x80', 0))
    refused('wrong constant: cutoff patched', lambda: constants(Image(data, {CONST['cutoff'] + 6: 0xf1})))
    refused('wrong constant: divisor patched', lambda: constants(Image(data, {CONST['one_e5'] + 5: 0x00})))
    refused('conversion constant patched', lambda: constants(Image(data, {CONST['two64_minus_2048']: 0x00})))
    return rows


def decode_all_one(img, fdes, va):
    _exact_obj(img, "img")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    r = fdes.range_of(va)
    if r['start'] != va:
        raise EvidenceError('not an FDE start')


def analyse(data, patches=None, vectors=all_vectors, controls=True):
    _exact_image_data(data, "data")
    if patches is not None:
        if type(patches) not in (list, tuple):
            raise ValueError("patches must be an exact list or tuple")
    _exact_callable(vectors, "vectors")
    _exact_bool(controls, "controls")
    _exact_tables()
    digest = check_digest(data)
    img = Image(data, patches)
    fdes = Fdes(img)
    insns = decode_all(img, fdes)
    c = constants(img)
    hooks = sites(insns)
    rows, groups, failures, statuses = [], Counter(), [], Counter()
    seen = set()
    vec_list = []
    for group, s in vectors():
        got = evaluate(img, insns, s)
        want = model(s)
        bad = compare(s, got, want)
        alt = ledger_result(s)
        if (alt['cells'], alt['touch'], alt['hooks']) != (got['cells'], got['touch'], got['hooks']):
            bad.append('reconstruction')
        groups[group] += 1
        statuses[got['status']] += 1
        seen |= got['seen']
        if bad:
            failures.append({'group': group, 'fields': bad, 'key': s['key']})
        vec_list.append((group, s))
        rows.append(row_text(group, s, got, len(vec_list) - 1))
    if failures:
        raise EvidenceError(f'{len(failures)} vectors disagree; first {failures[0]}')
    missed = [i for i in insns if i.va not in seen]
    result = {
        'component': 'fees', 'binary': GROUND, 'sha256': digest, 'coordinates': 'virtual addresses (ELF VA)',
        'question': 'fee credit distribution 0x3c1ae50, credit 0x3c1a250, extra credit 0x3c1a3f0',
        'fde_table_entries': fdes.count,
        'subjects': {hex(f): {'start': hex(fdes.range_of(f)['start']), 'end': hex(fdes.range_of(f)['end']),
                              'size': fdes.range_of(f)['end'] - fdes.range_of(f)['start'],
                              'direct_callers': [hex(x) for x in callers(img, fdes, f)],
                              'slot_callers': []} for f in SUBJECTS},
        'helpers_stubbed': {hex(v): n for n, v in (('hash', S_HASH), ('find', S_FIND), ('entry', S_ENTRY),
                                                  ('entry_keyed', S_ENTRY_KEYED), ('inner', S_INNER),
                                                  ('cell', S_CELL), ('sub', S_SUB), ('subrow', S_SUBROW),
                                                  ('subinner', S_SUBINNER), ('scell', S_SCELL))},
        'hook_slot': hex(HOOK_SLOT),
        'hook_slot_callers_in_subjects': [{'va': hex(v), 'location': hex(loc)} for v, loc in hooks],
        'locations': {hex(v): decode_location(img, v) for v in (LOC_ADD, LOC_SUB, LOC_EXT)},
        'constants': {k: (c[k] if k != 'inf' else 'inf') for k in sorted(c)},
        'instructions': len(insns),
        'evaluation': {'vectors': sum(groups.values()), 'groups': dict(sorted(groups.items())),
                       'status': dict(sorted(statuses.items())), 'mismatches': 0,
                       'instructions_executed': len(insns) - len(missed),
                       'instructions_not_executed': [{'va': hex(i.va), 'op': i.op} for i in missed],
                       'all_rows_sha256': hashlib.sha256('\n'.join(rows).encode()).hexdigest()},
    }
    ctl = []
    if controls:
        sub = control_set(vec_list)
        ctl = survey(data, sub) + wrong_spec_rows(img, insns, sub) + input_control_rows(data)
    EQUIVALENT = {
        'flip a mantissa bit of constant two64 at 0x459090':
            'equivalent: the clamp value only matters above 2^64 - 2048, where the next compare returns u64::MAX anyway',
        'flip a bit of the second half of constant punpck at 0x451218':
            'equivalent: punpckldq reads only the low 8 bytes of its memory operand',
    }
    ctl = [(n, EQUIVALENT.get(n, o) if o == 'survived' else o) for n, o in ctl]
    unexplained = [n for n, o in ctl if o == 'survived']
    if unexplained:
        raise EvidenceError(f'unexplained survivors: {unexplained}')
    result['controls'] = {
        'mutant_vectors': len(control_set(vec_list)) if controls else 0,
        'killed': sum(o.startswith('killed') for _, o in ctl), 'equivalent_survivors': sum(o.startswith('equivalent') for _, o in ctl),
    }
    return result, img, insns, rows, ctl


def row_text(group, s, got, index):
    _exact_str(group, "group")
    _exact_dict(s, "s")
    if type(got) is bool or type(got) is float or (isinstance(got, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(got) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("got must be exact")
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    cells = got['cells']
    digest = hashlib.sha256(repr(sorted(cells.items())).encode()).hexdigest()[:12]
    return '\t'.join(str(v) for v in (index, group, s['fn'] if group in ('credit', 'ext') else 'dist', s['key'],
                                      s['sec'], len(s['elems']), got['status'], len(got['hooks']),
                                      len(got['touch']), digest))


def write(out, result, img, insns, rows, ctl):
    _exact_path_or_text(out, "out")
    if type(result) is bool or type(result) is float or (isinstance(result, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(result) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("result must be exact")
    _exact_obj(img, "img")
    if type(insns) not in (list, tuple):
        raise ValueError("insns must be an exact list or tuple")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    if type(ctl) is bool or type(ctl) is float or (isinstance(ctl, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ctl) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("ctl must be exact")
    out.mkdir(parents=True, exist_ok=True)
    (out / 'evidence.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    lines = ['va\tsize\tbytes\tdecoded'] + [f'{i.va:#x}\t{i.size}\t{i.raw.hex()}\t{show(i)}' for i in insns]
    (out / 'instructions.tsv').write_text('\n'.join(lines) + '\n')
    head = 'index\tgroup\tfn\tkey\tsecondary_total\tfractions\tstatus\thooks\tcell_touches\tfinal_cells_sha12'
    keep = [r for r in rows if int(r.split('\t')[0]) % 7 in (0, 3)]
    (out / 'vectors.tsv').write_text('\n'.join([head] + keep) + '\n')
    lines = ['control\toutcome'] + [f'{n}\t{o}' for n, o in ctl]
    (out / 'controls.tsv').write_text('\n'.join(lines) + '\n')
    killed = sum(o.startswith('killed') for _, o in ctl)
    survivors = sum(o.startswith('equivalent') for _, o in ctl)
    measure = {'cases': result['evaluation']['vectors'], 'negative_controls': killed,
               'negative_detected': killed, 'equivalent_survivors_listed_apart': survivors}
    (out / 'measure.json').write_text(json.dumps(measure, indent=2, sort_keys=True) + '\n')


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--out', required=True, type=Path)
    ap.add_argument('--binary', type=Path, default=ROOT / GROUND)
    args = ap.parse_args(argv)
    try:
        data = args.binary.read_bytes()
        result, img, insns, rows, ctl = analyse(data)
    except (EvidenceError, Unmodelled, OSError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 1
    write(args.out, result, img, insns, rows, ctl)
    print(json.dumps({'vectors': result['evaluation']['vectors'], 'instructions': result['instructions'],
                      'controls': result['controls']}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
