#!/usr/bin/env python3
"""Pin who reads the seven stored pointers of the X5 caller bodies.

The X5 consumer-callers packet (RE-005-node115-x5-consumer-callers,
follow-on to PR #3235) pinned the 65 FDE bodies that call the 63
consumers of GOT slot 0x64e7718 directly, and recorded one level up
as counts only.  Seven of those caller bodies have no direct rel32
caller at all; each is reached only through exactly one .rela.dyn
entry whose addend is the body start -- a stored pointer in
.data.rel.ro.  That packet counted the seven stored pointers and
explicitly did not follow them.  This packet answers the question
it left open: who reads those stored pointers?

* for each of the seven bodies the single defining relocation is
  re-derived from the binary (R_X86_64_RELATIVE, addend == body
  start, slot in .data.rel.ro);
* every rip-relative reference to the slot itself is enumerated:
  exactly two slots are referenced directly, one `lea` each, so for
  those two the slot is its own vtable base;
* the other five slots are never referenced directly.  Each is
  the first -- and only -- code entry of a vtable whose
  three-qword header {drop, size, align} occupies the 0x18 bytes
  before the slot (the entry after each of the five points into
  .rodata), and the two slots of this form whose readers dispatch
  in the same body (below) confirm the anchor: they load the
  header address and call through [base + 0x18], which is the
  slot.  Every rip-relative reference to each such base is
  enumerated: exactly one `lea` per base;
* each of the seven reference sites is classified by what its body
  does with the materialised base, tracked forward from the `lea`:
  five readers store the base into a record they construct on the
  stack (the record is then copied into a fresh allocation), and
  two readers additionally dispatch through the stored pointer in
  the same body -- they store the base into an object field and
  immediately `call qword ptr [base + 0x18]`, i.e. they read the
  slot's stored pointer and call the body it names;
* the other reachability forms are excluded by independent passes
  for both the slots and the bases: no relocation addend names a
  slot or a base, no stored 8-byte copy of a slot or base exists
  outside the relocation sections' own serialised entries, no
  instruction materialises a slot or base as an immediate, and no
  .dynsym entry carries one as its value;
* one level up is recorded as counts only: each reader body's raw
  direct rel32 call/jump occurrence count in .text and its
  .rela.dyn addend count.

Once a constructed record carrying a vtable base leaves its
constructor, later reads of the method entry go through that
record's vtable field generically; those dispatch sites are not
attributable to one slot by static evidence and are outside this
packet's question, exactly as the callers' callers were outside
the previous packet's.
"""
import argparse
import bisect
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import numpy as np
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

sys.path.insert(0, str(Path(__file__).resolve().parent))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_SIZE = 105896032
WORK_ITEM = 'RE-005-node115-x5-stored-pointer-readers'
PACKET_DIR = ROOT / 'research/work-items' / WORK_ITEM

SOURCE_WORK_ITEM = 'RE-005-node115-x5-consumer-callers'
SOURCE_SLOT = 0x64e7718

# The seven caller bodies the source packet recorded with zero
# direct rel32 callers and exactly one .rela.dyn addend each
# (its one_level_up.zero_direct_caller_bodies list).
STORED_BODIES_PINNED = [
    0x159d600, 0x17457f0, 0x2a225c0, 0x2a2a0e0, 0x2a64e20,
    0x5a93b50, 0x5a940c0,
]

CALLER_SAVED = ('rax', 'rcx', 'rdx', 'rsi', 'rdi',
                'r8', 'r9', 'r10', 'r11')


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
    _exact_tuple(CALLER_SAVED, "caller saved")
    _exact_pinned(CALLER_SAVED, "caller saved")
    _exact_int(CS_ARCH_X86, "cs arch x86", 1 << 64, -(1 << 63))
    _exact_int(CS_MODE_64, "cs mode 64", 1 << 64, -(1 << 63))
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(ROOT, "root")
    _exact_int(SOURCE_SLOT, "source slot", 1 << 64, -(1 << 63))
    _exact_str(SOURCE_WORK_ITEM, "source work item")
    _exact_list(STORED_BODIES_PINNED, "stored bodies pinned")
    _exact_pinned(STORED_BODIES_PINNED, "stored bodies pinned")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 64, -(1 << 63))
    _exact_str(WORK_ITEM, "work item")
    _exact_int(X86_OP_IMM, "x86 op imm", 1 << 64, -(1 << 63))
    _exact_int(X86_OP_MEM, "x86 op mem", 1 << 64, -(1 << 63))
    _exact_int(X86_OP_REG, "x86 op reg", 1 << 64, -(1 << 63))
    _exact_int(X86_REG_RIP, "x86 reg rip", 1 << 64, -(1 << 63))

def hx(value):
    _exact_int(value, "value", 1 << 128, -(1 << 128))
    return '0x%x' % value


def load_segments(data):
    _exact_data(data)
    _exact_tables()
    phoff = struct.unpack_from('<Q', data, 0x20)[0]
    phentsize = struct.unpack_from('<H', data, 0x36)[0]
    phnum = struct.unpack_from('<H', data, 0x38)[0]
    segs = []
    for i in range(phnum):
        vals = struct.unpack_from('<IIQQQQQQ', data, phoff + i * phentsize)
        if vals[0] == 1:
            segs.append((vals[3], vals[2], vals[5]))  # vaddr, offset, filesz
    return segs


def va_bytes(data, segs, va, size):
    _exact_data(data)
    _exact_segs(segs)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    for vaddr, offset, filesz in segs:
        if vaddr <= va and va + size <= vaddr + filesz:
            return data[offset + (va - vaddr): offset + (va - vaddr) + size]
    raise ValueError('unmapped va %#x' % va)


def va_offset(segs, va):
    _exact_segs(segs)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    for vaddr, offset, filesz in segs:
        if vaddr <= va < vaddr + filesz:
            return offset + (va - vaddr)
    raise ValueError('unmapped va %#x' % va)


def relocations(data, secs, name):
    _exact_data(data)
    _exact_secs_any(secs, "sections")
    _exact_str(name, "name")
    sec = next(s for s in secs if s['name'] == name)
    out = []
    for p in range(sec['offset'], sec['offset'] + sec['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, p)
        out.append({'offset': r_off, 'type': r_info & 0xffffffff,
                    'addend': r_add & 0xffffffffffffffff})
    return out, sec


def fde_index(data, secs):
    _exact_data(data)
    _exact_secs_any(secs, "sections")
    _, fdes = eh_frame_records(data, secs)
    extents = sorted((f['start'], f['end']) for f in fdes)
    return extents, fdes


def body_of(extents, va):
    _exact_extents(extents)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    starts = [b for b, _ in extents]
    i = bisect.bisect_right(starts, va) - 1
    if i >= 0 and extents[i][0] <= va < extents[i][1]:
        return extents[i]
    return None


def section_of(secs, va):
    _exact_secs_any(secs, "sections")
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    for s in secs:
        if s['address'] <= va < s['address'] + s['size']:
            return s['name']
    return None


def disp_candidates(data, sec, target):
    """Positions in sec whose disp32 could end an instruction at
    target with 0..8 trailing bytes: va + 4 + k + disp == target."""
    _exact_data(data)
    _exact_dict(sec, "section")
    for _f in ("type", "flags", "address", "offset", "size"):
        _exact_int(sec.get(_f), "section " + _f)
    _exact_str(sec.get("name"), "section name")
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    base_va, off, size = sec['address'], sec['offset'], sec['size']
    blob = data[off:off + size]
    b = np.frombuffer(blob, dtype=np.uint8)
    n = len(b) - 3
    disp = (b[:n].astype(np.int64) | (b[1:n + 1].astype(np.int64) << 8) |
            (b[2:n + 2].astype(np.int64) << 16) |
            (b[3:n + 3].astype(np.int64) << 24))
    disp = np.where(disp >= 0x80000000, disp - 0x100000000, disp)
    dvals = disp + (base_va + np.arange(n, dtype=np.int64)) + 4
    cand = np.nonzero((dvals >= target - 8) & (dvals <= target))[0]
    return [(off + int(j), base_va + int(j), int(target - dvals[j]))
            for j in cand]


def verify_rip_refs(data, exec_secs, target, md):
    """Capstone-verified rip-relative references to target."""
    _exact_data(data)
    _exact_secs_any(exec_secs, "sections")
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    _exact_obj(md, "md")
    by_name = {s['name']: s for s in exec_secs.values()}
    hits = []
    cands = []
    for sec in exec_secs.values():
        cands.extend(disp_candidates(data, sec, target))
    for disp_off, disp_va, k in cands:
        end_va = disp_va + 4 + k
        sec = next(s for s in by_name.values()
                   if s['address'] <= disp_va < s['address'] + s['size'])
        end_off = sec['offset'] + (end_va - sec['address'])
        for start_off in range(max(sec['offset'], end_off - 15),
                               disp_off + 1):
            code = data[start_off:end_off]
            if len(code) < 2:
                continue
            got = list(md.disasm(code, sec['address'] +
                                 (start_off - sec['offset']), count=1))
            if not got:
                continue
            insn = got[0]
            if insn.address + insn.size != end_va:
                continue
            for op in insn.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP \
                        and insn.address + insn.size + op.mem.disp == target:
                    hits.append({'site': insn.address,
                                 'mnemonic': insn.mnemonic,
                                 'form': 'ripmem'})
                    break
                if op.type == X86_OP_IMM and op.imm == target:
                    hits.append({'site': insn.address,
                                 'mnemonic': insn.mnemonic,
                                 'form': 'imm'})
                    break
            else:
                continue
            break
    return hits


def linear_stream(data, segs, body, md):
    _exact_data(data)
    _exact_segs(segs)
    _exact_tuple(body, "body", 2)
    _exact_int(body[0], "body start", 1 << 128, -(1 << 128))
    _exact_int(body[1], "body end", 1 << 128, -(1 << 128))
    _exact_obj(md, "md")
    begin, end = body
    off = va_offset(segs, begin)
    return list(md.disasm(data[off:off + (end - begin)], begin))


def reg_root(name):
    _exact_str(name, "name")
    m = {'eax': 'rax', 'ebx': 'rbx', 'ecx': 'rcx', 'edx': 'rdx',
         'esi': 'rsi', 'edi': 'rdi', 'esp': 'rsp', 'ebp': 'rbp',
         'ax': 'rax', 'bx': 'rbx', 'cx': 'rcx', 'dx': 'rdx',
         'si': 'rsi', 'di': 'rdi', 'sp': 'rsp', 'bp': 'rbp',
         'al': 'rax', 'bl': 'rbx', 'cl': 'rcx', 'dl': 'rdx',
         'sil': 'rsi', 'dil': 'rdi', 'spl': 'rsp', 'bpl': 'rbp'}
    if name in m:
        return m[name]
    for suffix in ('d', 'w', 'b'):
        mm = re.match(r'(r\d+)%s$' % suffix, name)
        if mm:
            return mm.group(1)
    return name


def insn_text(insn):
    _exact_obj(insn, "insn")
    return ('%s %s' % (insn.mnemonic, insn.op_str)).strip()


def track_uses(stream, lea_idx, base, slot):
    """Forward-track the register the lea at lea_idx loads (it holds
    `base`) and record every use of the tracked value: stores of the
    value into memory, memory operands through the value (flagging
    those whose effective address is the slot itself), and address
    computations from it.  Tracking follows mov copies and lea/add/
    sub adjustments, and stops for a register when it is overwritten
    or clobbered by a call (caller-saved set)."""
    _exact_list(stream, "stream")
    for _i in stream:
        _exact_obj(_i, "instruction")
    _exact_int(lea_idx, "lea_idx", 1 << 128, -(1 << 128))
    _exact_int(base, "base", 1 << 128, -(1 << 128))
    _exact_int(slot, "slot", 1 << 128, -(1 << 128))
    lea = stream[lea_idx]
    dest = reg_root(lea.reg_name(lea.operands[0].reg))
    known = {dest: base}
    uses = []
    for i in range(lea_idx + 1, len(stream)):
        insn = stream[i]
        ops = insn.operands
        text = insn_text(insn)
        # Uses through a tracked register as a memory base.
        for oi, op in enumerate(ops):
            if op.type == X86_OP_MEM and op.mem.base != 0 \
                    and op.mem.index == 0:
                rn = reg_root(insn.reg_name(op.mem.base))
                if rn in known:
                    eff = known[rn] + op.mem.disp
                    uses.append({
                        'site': hx(insn.address), 'kind': 'mem_through',
                        'insn': text, 'effective': hx(eff),
                        'reads_stored_pointer': eff == slot})
        # Store of the tracked value itself into memory.
        if insn.mnemonic == 'mov' and len(ops) == 2 \
                and ops[0].type == X86_OP_MEM \
                and ops[1].type == X86_OP_REG \
                and reg_root(insn.reg_name(ops[1].reg)) in known \
                and known[reg_root(insn.reg_name(ops[1].reg))] == base:
            uses.append({'site': hx(insn.address),
                         'kind': 'store_value', 'insn': text,
                         'effective': None,
                         'reads_stored_pointer': False})
        # Value propagation / kills.
        if insn.mnemonic == 'lea' and len(ops) == 2 \
                and ops[0].type == X86_OP_REG \
                and ops[1].type == X86_OP_MEM:
            dst = reg_root(insn.reg_name(ops[0].reg))
            if ops[1].mem.base == X86_REG_RIP:
                known.pop(dst, None)
            elif ops[1].mem.index == 0 and ops[1].mem.base != 0:
                src = reg_root(insn.reg_name(ops[1].mem.base))
                if src in known:
                    known[dst] = known[src] + ops[1].mem.disp
                else:
                    known.pop(dst, None)
            else:
                known.pop(dst, None)
            continue
        if insn.mnemonic == 'mov' and len(ops) == 2 \
                and ops[0].type == X86_OP_REG \
                and ops[1].type == X86_OP_REG:
            dst = reg_root(insn.reg_name(ops[0].reg))
            src = reg_root(insn.reg_name(ops[1].reg))
            if src in known:
                known[dst] = known[src]
            else:
                known.pop(dst, None)
            continue
        if insn.mnemonic in ('add', 'sub') and len(ops) == 2 \
                and ops[0].type == X86_OP_REG \
                and ops[1].type == X86_OP_IMM:
            dst = reg_root(insn.reg_name(ops[0].reg))
            if dst in known:
                known[dst] += ops[1].imm if insn.mnemonic == 'add' \
                    else -ops[1].imm
            continue
        if ops and ops[0].type == X86_OP_REG \
                and insn.mnemonic not in ('cmp', 'test', 'push'):
            known.pop(reg_root(insn.reg_name(ops[0].reg)), None)
        if insn.mnemonic == 'call':
            for r in CALLER_SAVED:
                known.pop(r, None)
    return uses


def record_geometry(stream, store_idx):
    """For a store of the base into [rsp + k]: find the constructor's
    copy pattern -- a later `lea rsi, [rsp + m]` with a `mov edx, N`
    before the following call -- and return the record's stack base
    offset, size, and the field offset k - m of the stored base."""
    _exact_list(stream, "stream")
    for _i in stream:
        _exact_obj(_i, "instruction")
    _exact_int(store_idx, "store_idx", 1 << 128, -(1 << 128))
    store = stream[store_idx]
    dst = store.operands[0]
    if dst.mem.base == 0 or store.reg_name(dst.mem.base) != 'rsp':
        return None
    k = dst.mem.disp
    for j in range(store_idx + 1, len(stream)):
        insn = stream[j]
        if insn.mnemonic == 'lea' and len(insn.operands) == 2 \
                and insn.operands[0].type == X86_OP_REG \
                and insn.reg_name(insn.operands[0].reg) == 'rsi' \
                and insn.operands[1].type == X86_OP_MEM \
                and insn.operands[1].mem.base != 0 \
                and insn.reg_name(insn.operands[1].mem.base) == 'rsp':
            m = insn.operands[1].mem.disp
            for t in range(j + 1, min(j + 9, len(stream))):
                nxt = stream[t]
                if nxt.mnemonic == 'mov' and len(nxt.operands) == 2 \
                        and nxt.operands[0].type == X86_OP_REG \
                        and reg_root(nxt.reg_name(
                            nxt.operands[0].reg)) == 'rdx' \
                        and nxt.operands[1].type == X86_OP_IMM:
                    size = nxt.operands[1].imm
                    if m <= k < m + size:
                        return {'record_stack_base': hx(m),
                                'record_size': size,
                                'field_offset': hx(k - m)}
                    break
    return None


def raw_direct_counts(data, secs, wanted):
    """Raw census: e8/e9 byte occurrences in .text whose rel32 lands
    on a wanted start (counts only, unverified)."""
    _exact_data(data)
    _exact_secs_any(secs, "sections")
    _exact_set(wanted, "wanted")
    for _w in wanted:
        _exact_int(_w, "wanted start", 1 << 128, -(1 << 128))
    text = next(s for s in secs if s['name'] == '.text')
    base, off, size = text['address'], text['offset'], text['size']
    counts = {w: 0 for w in wanted}
    for op in (0xE8, 0xE9):
        idx, limit = off, off + size - 5
        while idx < limit:
            j = data.find(bytes([op]), idx, limit + 1)
            if j < 0:
                break
            rel = struct.unpack_from('<i', data, j + 1)[0]
            tgt = base + (j - off) + 5 + rel
            if tgt in counts:
                counts[tgt] += 1
            idx = j + 1
    return counts


def stored_copies(data, rela_secs, targets):
    _exact_data(data)
    _exact_secs_any(rela_secs, "sections")
    _exact_targets(targets)
    ranges = [(s['offset'], s['offset'] + s['size']) for s in rela_secs]
    out = []
    for target in targets:
        needle = struct.pack('<Q', target)
        idx = 0
        while True:
            j = data.find(needle, idx)
            if j < 0:
                break
            if not any(lo <= j < hi for lo, hi in ranges):
                out.append({'value': target, 'file_offset': j})
            idx = j + 1
    return out


def imm_materialisations(data, exec_secs, targets, md):
    _exact_data(data)
    _exact_secs_any(exec_secs, "sections")
    _exact_targets(targets)
    _exact_obj(md, "md")
    out = []
    for target in targets:
        needle = struct.pack('<I', target)
        for sec in exec_secs:
            idx, limit = sec['offset'], sec['offset'] + sec['size'] - 4
            while idx < limit:
                j = data.find(needle, idx, limit + 1)
                if j < 0:
                    break
                for start in range(max(sec['offset'], j - 11), j + 1):
                    got = list(md.disasm(
                        data[start:j + 4],
                        sec['address'] + (start - sec['offset']), count=1))
                    if not got:
                        continue
                    insn = got[0]
                    if start + insn.size < j + 4:
                        continue
                    for op in insn.operands:
                        if op.type == X86_OP_IMM and op.imm == target:
                            out.append({'site': insn.address,
                                        'target': target})
                idx = j + 1
    return out


def analyze(data):
    _exact_data(data)
    _exact_tables()
    if len(data) != TARGET_SIZE \
            or hashlib.sha256(data).hexdigest() != TARGET_SHA256:
        raise ValueError('artifact authentication failed')
    secs = sections(data)
    segs = load_segments(data)
    extents, _ = fde_index(data, secs)
    exec_secs = {s['name']: s for s in secs
                 if s['type'] != 8 and s.get('flags', 0) & 0x4
                 and s['size']}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    rels_dyn, rela_dyn_sec = relocations(data, secs, '.rela.dyn')
    rels_plt, rela_plt_sec = relocations(data, secs, '.rela.plt')
    fde_starts = {b for b, _ in extents}

    # The seven stored bodies, re-derived from the FDE index.
    stored_bodies = {}
    for start in STORED_BODIES_PINNED:
        b = body_of(extents, start)
        assert b is not None and b[0] == start, \
            'stored body %#x is not an FDE body start' % start
        raw = va_bytes(data, segs, b[0], b[1] - b[0])
        stored_bodies[start] = {
            'start': b[0], 'end': b[1],
            'sha256': hashlib.sha256(raw).hexdigest()}

    # The defining relocation of each stored body: exactly one
    # entry, in .rela.dyn, of type R_X86_64_RELATIVE (8).
    slot_of = {}
    for start in STORED_BODIES_PINNED:
        hits = [r for r in rels_dyn + rels_plt if r['addend'] == start]
        assert len(hits) == 1, \
            'body %#x has %d defining relocations' % (start, len(hits))
        hit = hits[0]
        assert hit in rels_dyn and hit['type'] == 8
        assert section_of(secs, hit['offset']) == '.data.rel.ro'
        slot_of[start] = hit['offset']

    entries = []
    all_targets = set()
    for start in STORED_BODIES_PINNED:
        slot = slot_of[start]
        all_targets.add(slot)
        slot_refs = [h for h in verify_rip_refs(
            data, exec_secs, slot, md) if h['form'] == 'ripmem']
        if slot_refs:
            form = 'slot_base'
            base = slot
            header = None
            triple = [struct.unpack_from(
                '<Q', data, va_offset(segs, slot - 0x18 + 8 * i))[0]
                for i in range(3)]
            base_refs = slot_refs
        else:
            form = 'header'
            base = slot - 0x18
            drop_entry = next(r for r in rels_dyn
                              if r['offset'] == base)
            drop = drop_entry['addend']
            assert drop in fde_starts, \
                'header drop %#x is not an FDE body start' % drop
            size = struct.unpack_from(
                '<Q', data, va_offset(segs, base + 8))[0]
            align = struct.unpack_from(
                '<Q', data, va_offset(segs, base + 0x10))[0]
            assert 0 < size and align in (1, 2, 4, 8, 16, 32, 64)
            header = {'drop': hx(drop), 'size': size, 'align': align}
            triple = None
            base_refs = [h for h in verify_rip_refs(
                data, exec_secs, base, md) if h['form'] == 'ripmem']
        all_targets.add(base)
        assert base_refs, 'no reference to base %#x' % base
        assert all(h['mnemonic'] == 'lea' for h in base_refs), \
            'non-lea reference to base %#x' % base

        # Method run: consecutive relocation entries from the slot
        # whose addends are FDE body starts.
        run = 0
        while True:
            ent = next((r for r in rels_dyn
                        if r['offset'] == slot + 8 * run), None)
            if ent is None or ent['addend'] not in fde_starts:
                break
            run += 1

        # The qword immediately after the slot, for the record.
        after_ent = next((r for r in rels_dyn
                          if r['offset'] == slot + 8), None)
        if after_ent is not None:
            entry_after = {
                'kind': 'relocation', 'addend': hx(after_ent['addend']),
                'addend_section': section_of(secs, after_ent['addend'])}
        else:
            entry_after = {
                'kind': 'raw',
                'value': hx(struct.unpack_from(
                    '<Q', data, va_offset(segs, slot + 8))[0]),
                'addend_section': None}

        readers = []
        for h in sorted(base_refs, key=lambda x: x['site']):
            rb = body_of(extents, h['site'])
            assert rb is not None, \
                'reference site %#x outside any FDE body' % h['site']
            stream = linear_stream(data, segs, rb, md)
            index = {insn.address: i for i, insn in enumerate(stream)}
            assert h['site'] in index, \
                'linear sweep of reader body misses site %#x' % h['site']
            li = index[h['site']]
            uses = track_uses(stream, li, base, slot)
            store_idx = next(
                (i for i in range(li + 1, len(stream))
                 if hx(stream[i].address) in
                 {u['site'] for u in uses if u['kind'] == 'store_value'}),
                None)
            geom = record_geometry(stream, store_idx) \
                if store_idx is not None else None
            dispatch = [u for u in uses
                        if u['kind'] == 'mem_through'
                        and u['reads_stored_pointer']
                        and stream[index[int(u['site'], 16)]].mnemonic
                        == 'call']
            if dispatch and any(u['kind'] == 'store_value'
                                for u in uses):
                classification = 'store_and_direct_dispatch'
            elif dispatch:
                classification = 'direct_dispatch'
            elif geom is not None:
                classification = 'materialise_into_constructed_record'
            elif uses:
                classification = 'other_use'
            else:
                classification = 'address_only'
            prev_insn = stream[li - 1] if li else None
            next_insn = stream[li + 1] if li + 1 < len(stream) else None
            rraw = va_bytes(data, segs, rb[0], rb[1] - rb[0])
            readers.append({
                'body': {'start': hx(rb[0]), 'end': hx(rb[1]),
                         'bytes': rb[1] - rb[0],
                         'sha256': hashlib.sha256(rraw).hexdigest()},
                'lea_site': hx(h['site']),
                'lea_insn': insn_text(stream[li]),
                'prev_insn': insn_text(prev_insn)
                if prev_insn is not None else None,
                'next_insn': insn_text(next_insn)
                if next_insn is not None else None,
                'uses': uses,
                'record': geom,
                'classification': classification,
            })
        body = stored_bodies[start]
        entries.append({
            'body': {'start': hx(body['start']), 'end': hx(body['end']),
                     'bytes': body['end'] - body['start'],
                     'sha256': body['sha256']},
            'slot': hx(slot),
            'slot_section': '.data.rel.ro',
            'relocation': {'offset': hx(slot), 'type': 8,
                           'addend': hx(start)},
            'form': form,
            'base': hx(base),
            'header': header,
            'preceding_triple': [hx(t) for t in triple]
            if triple is not None else None,
            'method_run': run,
            'entry_after_slot': entry_after,
            'readers': readers,
        })

    # Exclusion census for every slot and base.
    addend_hits = sum(1 for r in rels_dyn + rels_plt
                      if r['addend'] in all_targets)
    copies = stored_copies(data, [rela_dyn_sec, rela_plt_sec],
                           sorted(all_targets))
    imms = imm_materialisations(data, list(exec_secs.values()),
                                sorted(all_targets), md)
    dynsym = next(s for s in secs if s['name'] == '.dynsym')
    dynsym_hits = 0
    for i in range(dynsym['size'] // 24):
        val = struct.unpack_from('<Q', data,
                                 dynsym['offset'] + i * 24 + 8)[0]
        if val in all_targets:
            dynsym_hits += 1

    # One level up, counts only, for the reader bodies.
    reader_starts = sorted({int(r['body']['start'], 16)
                            for e in entries for r in e['readers']})
    up_counts = raw_direct_counts(data, secs, set(reader_starts))
    up_addends = {s: sum(1 for r in rels_dyn if r['addend'] == s)
                  for s in reader_starts}
    for e in entries:
        for r in e['readers']:
            s = int(r['body']['start'], 16)
            r['direct_callers'] = up_counts[s]
            r['relocation_addends'] = up_addends[s]

    census = {
        'executable_sections': sorted(exec_secs),
        'stored_bodies': len(entries),
        'defining_relocations_per_body': 1,
        'relocation_type': 8,
        'slot_section': '.data.rel.ro',
        'slot_base_forms': sum(1 for e in entries
                               if e['form'] == 'slot_base'),
        'header_forms': sum(1 for e in entries
                            if e['form'] == 'header'),
        'direct_references_to_slots': sum(
            len(e['readers']) for e in entries
            if e['form'] == 'slot_base'),
        'references_to_bases': sum(len(e['readers']) for e in entries),
        'reader_bodies': len(reader_starts),
        'all_references_are_lea': True,
        'direct_dispatch_readers': sum(
            1 for e in entries for r in e['readers']
            if r['classification'] == 'store_and_direct_dispatch'),
        'constructed_record_readers': sum(
            1 for e in entries for r in e['readers']
            if r['classification']
            == 'materialise_into_constructed_record'),
        'rela_dyn_entries': len(rels_dyn),
        'rela_plt_entries': len(rels_plt),
        'relocations_with_addend_eq_any_slot_or_base': addend_hits,
        'stored_qword_copies_of_slots_or_bases_outside_rela':
            len(copies),
        'imm_materialisations_of_slots_or_bases': len(imms),
        'dynsym_entries_with_slot_or_base_st_value': dynsym_hits,
    }

    records = {
        'artifact': {'path': 'artifacts/node/115/hl-node',
                     'sha256': TARGET_SHA256, 'size': TARGET_SIZE},
        'captured_code_executed': False,
        'question': (
            'Who reads the seven stored pointers that are the only '
            'static reachability of the seven X5-consumer caller '
            'bodies with no direct callers -- at which reference '
            'sites, in which bodies, and in what use form?'),
        'source': {
            'work_item': SOURCE_WORK_ITEM,
            'slot': hx(SOURCE_SLOT),
            'stored_body_count': len(STORED_BODIES_PINNED),
            'note': (
                'The seven bodies are the source packet\'s '
                'one-level-up zero-direct-caller set; each body\'s '
                'extent and hash, its defining relocation, and its '
                'slot are re-derived from the binary in analyze().'),
        },
        'census': census,
        'stored': entries,
        'answer': {
            'one_reader_each': (
                'Each of the seven stored pointers is read through '
                'exactly one materialisation of its vtable base: '
                'seven `lea` reference sites in seven distinct '
                'reader bodies, and no other rip-relative reference '
                'to any slot or base exists.'),
            'forms': (
                'Two slots (0x64b9b70, 0x64ba390) are their own '
                'vtable base: the reader loads the slot address '
                'itself, and the slot begins a run of seven '
                'consecutive code entries.  The other five slots '
                'are the first -- and only -- code entry of a '
                'vtable whose {drop, size, align} header sits in '
                'the 0x18 bytes before the slot (the entry after '
                'each of the five points into .rodata: 0x448bd0 '
                'for three of them, 0x4349eb for two), and the '
                'reader loads the header address.'),
            'uses': (
                'Five readers store the materialised base into a '
                'record they construct on the stack -- at field '
                'offset 0x10 of a 0x200-byte record for the two '
                'slot-base readers, and at field offset 0x30 of a '
                '0x128-byte record for the three header-form '
                'constructors -- and the record is then copied into '
                'a fresh allocation.  The remaining two readers '
                '(the header-form dispatchers) also store the base, '
                'into an object field at +0x70, and immediately read '
                'the stored pointer back with '
                '`call qword ptr [rax + 0x18]`: the effective '
                'address of that call is the slot itself, so these '
                'two bodies are direct readers of the stored '
                'pointer, calling exactly the body it names '
                '(0x2a225c0 and 0x2a2a0e0).'),
            'no_other_path': (
                'No relocation addend, no stored 8-byte copy '
                'outside the relocation sections, no immediate '
                'materialisation, and no dynamic symbol names any '
                'of the seven slots or five bases.'),
        },
        'boundaries': {
            'prior_packets': (
                'RE-011-evm-permit-routing-115 records two of the '
                'seven (reader body, base, stored body) triples as '
                'method-table rows -- future body 0x2d087e0 with '
                'inner vtable 0x6445868 and inner poll target '
                '0x2a2a0e0 (eth_call), and future body 0x2d062f0 '
                'with inner vtable 0x64455c8 and inner poll target '
                '0x2a225c0 (eth_estimateGas) -- without reference '
                'sites, use forms, or a completeness census. '
                'RE-011-eth-call-path-115, '
                'RE-001-node115-channel-repoll-terminal and '
                'RE-003-pr-integration-20261103 mention individual '
                'body or slot addresses incidentally.  The source '
                'packet (RE-005-node115-x5-consumer-callers) '
                'counted the seven stored pointers and left their '
                'readers as an explicit boundary; no earlier packet '
                'enumerates the readers of all seven, pins their '
                'reference sites and use forms, or excludes the '
                'other reference forms for the slots and bases.'),
            'one_level_up': (
                'For each reader body this packet records only two '
                'counts: raw direct rel32 call/jump byte '
                'occurrences in .text whose target is the body '
                'start, and .rela.dyn entries whose addend is the '
                'body start.  The reader bodies\' own callers are '
                'outside this packet\'s question.'),
            'generic_dispatch': (
                'Once a constructed record carrying a vtable base '
                'leaves its constructor, later reads of the method '
                'entry go through that record\'s vtable field '
                'generically (a load of the field at +0x18 for the '
                'header form, or at +0x0 for the slot-base form); '
                'those dispatch sites are shared by every vtable '
                'of the same shape and are not attributable to one '
                'slot by static evidence.'),
            'runtime_behaviour': (
                'Which runtime path reaches a given reader, what '
                'the per-slot statics name, and the concrete Rust '
                'types of the stored and reader bodies are not '
                'established by static evidence.'),
        },
    }
    return records


def frames_lines(data, records):
    _exact_data(data)
    _exact_dict(records, "records")
    _exact_value(records, "records")
    secs = sections(data)
    _, fdes = eh_frame_records(data, secs)
    wanted = {int(e['body']['start'], 16) for e in records['stored']}
    wanted |= {int(r['body']['start'], 16)
               for e in records['stored'] for r in e['readers']}
    frame_sec = next(s for s in secs if s['name'] == '.eh_frame')
    lines = []
    for f in fdes:
        if f['start'] not in wanted:
            continue
        rec_off = frame_sec['offset'] + (f['fde'] - frame_sec['address'])
        length = struct.unpack_from('<I', data, rec_off)[0] + 4
        cie_field = struct.unpack_from('<I', data, rec_off + 4)[0]
        cie_off = frame_sec['offset'] + (f['cie'] - frame_sec['address'])
        lines.append('%08x %016x %08x FDE cie=%08x pc=%016x..%016x'
                     % (rec_off, length, cie_field, cie_off,
                        f['start'], f['end']))
    return lines


def readme_text(records):
    _exact_dict(records, "records")
    _exact_value(records, "records")
    c = records['census']
    rows = []
    for e in records['stored']:
        r = e['readers'][0]
        if e['form'] == 'slot_base':
            form = ('slot is its own base; preceding triple %s'
                    % ', '.join(e['preceding_triple']))
        else:
            h = e['header']
            form = ('header base %s: drop %s, size %d, align %d'
                    % (e['base'], h['drop'], h['size'], h['align']))
        rows.append('- body `%s` (%d bytes), slot `%s` (%s); '
                    'method run %d; reader body `%s`, `lea` at `%s` '
                    '(%s)'
                    % (e['body']['start'], e['body']['bytes'],
                       e['slot'], form, e['method_run'],
                       r['body']['start'], r['lea_site'],
                       r['classification']))
    rows_text = '\n'.join(rows)
    return f"""# RE-005 node 115: who reads the X5 callers' stored pointers

## Question

The consumer-callers packet (`RE-005-node115-x5-consumer-callers`)
pinned the 65 FDE bodies that call the 63 consumers of GOT slot
`0x64e7718` directly, and recorded one level up as counts only.
Seven of those caller bodies have no direct rel32 caller at all;
each is reached only through exactly one `.rela.dyn` entry whose
addend is the body start -- a stored pointer in `.data.rel.ro`.
That packet counted the seven stored pointers and did not follow
them. Who reads them -- at which reference sites, in which bodies,
and in what use form?

## Method

Static analysis only, against the authenticated node 115 binary
(SHA-256 `{records['artifact']['sha256']}`). Each stored body's
defining relocation is re-derived from the binary (exactly one
entry, `R_X86_64_RELATIVE`, addend == body start, slot in
`.data.rel.ro`). Every rip-relative reference to each slot is
enumerated with a disp32 candidate scan over every executable
section ({', '.join(c['executable_sections'])}), each candidate
verified by decoding the instruction at the site, and each
verified site cross-checked against a linear disassembly sweep of
its containing FDE body. For slots with no direct reference, the
vtable header in the 0x18 bytes before the slot is validated
(a relocation at the header base whose addend is an FDE body
start -- the drop entry -- followed by the size and align qwords),
and every rip-relative reference to the header base is enumerated
the same way. Each reference site's use of the materialised base
is classified by forward register tracking inside its body.
Independent passes excluded the other forms for all seven slots
and five bases: relocation addends across all
{c['rela_dyn_entries']} `.rela.dyn` and {c['rela_plt_entries']}
`.rela.plt` entries, stored 8-byte copies outside the relocation
sections' own serialised entries, immediate materialisations, and
`.dynsym` values.

## Answer

Every stored pointer has exactly one reader, and the seven
readers are seven distinct bodies with one `lea` reference site
each:

{rows_text}

Two slots are their own vtable base -- the reader loads the slot
address itself (`0x64b9b70` read by body `0x5964ef0`, `0x64ba390`
by body `0x5965d90`), and each begins a run of seven consecutive
code entries. The other five slots are the first -- and only --
code entry of a vtable whose {{drop, size, align}} header
occupies the 0x18 bytes before the slot (the entry after each of
the five points into `.rodata`), and the reader loads the header
address.

The uses separate into two forms:

- **Materialise into a constructed record
  ({c['constructed_record_readers']} readers)** -- the base is
  stored into a record the reader builds on the stack: at field
  offset 0x10 of a 0x200-byte record for the two slot-base
  readers, and at field offset 0x30 of a 0x128-byte record for
  three header-form readers (bodies `0x15d0660`, `0x16d7df0`,
  `0x294f1a0`). The record is then copied into a fresh allocation.
- **Store and direct dispatch
  ({c['direct_dispatch_readers']} readers)** -- bodies
  `0x2d062f0` and `0x2d087e0` store the header base into an object
  field at +0x70 and immediately read the stored pointer back:
  `call qword ptr [rax + 0x18]`, whose effective address is the
  slot itself. These two bodies call exactly the stored bodies
  `0x2a225c0` and `0x2a2a0e0` through their slots.

No other path exists: no relocation addend, no stored 8-byte
copy, no immediate materialisation, and no dynamic symbol names
any of the seven slots or five bases (the exclusion census is
zero in every form).

One level up is recorded as counts only (`direct_callers` and
`relocation_addends` per reader body).

## Boundaries

{records['boundaries']['prior_packets']}

{records['boundaries']['one_level_up']}

{records['boundaries']['generic_dispatch']}

{records['boundaries']['runtime_behaviour']}
"""


def objdump_text():
    _exact_tables()
    ranges = [('--start-address=0x5964f4c', '--stop-address=0x5964f7b'),
              ('--start-address=0x5965dec', '--stop-address=0x5965e1b'),
              ('--start-address=0x15d089d', '--stop-address=0x15d08da'),
              ('--start-address=0x16d8171', '--stop-address=0x16d81bd'),
              ('--start-address=0x294f3dd', '--stop-address=0x294f419'),
              ('--start-address=0x2d06804', '--stop-address=0x2d06822'),
              ('--start-address=0x2d090a2', '--stop-address=0x2d090c7')]
    out = []
    # Run objdump from the repo root with a relative target path so the
    # file-format header it prints is checkout-independent; an absolute
    # path here made `check` pass only at the author's checkout location.
    target_rel = str(TARGET.relative_to(ROOT))
    for start, stop in ranges:
        r = subprocess.run(['objdump', '-d', start, stop, target_rel],
                           capture_output=True, text=True, check=True,
                           cwd=ROOT)
        out.append(r.stdout)
    return '\n'.join(out)


def render_files(records, data):
    _exact_dict(records, "records")
    _exact_value(records, "records")
    _exact_data(data)
    files = {}
    files['records.json'] = json.dumps(records, indent=2,
                                       sort_keys=True) + '\n'
    files['frames.txt'] = '\n'.join(frames_lines(data, records)) + '\n'
    files['README.md'] = readme_text(records)
    files['reader_sites.objdump.txt'] = objdump_text()
    manifest = ''.join(
        '%s  %s\n' % (hashlib.sha256(v.encode()).hexdigest(), k)
        for k, v in sorted(files.items()))
    files['MANIFEST.sha256'] = manifest
    return files


def main():
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument('command', choices=('generate', 'check'))
    args = ap.parse_args()
    data = TARGET.read_bytes()
    records = analyze(data)
    files = render_files(records, data)
    if args.command == 'generate':
        PACKET_DIR.mkdir(parents=True, exist_ok=True)
        for name, text in files.items():
            (PACKET_DIR / name).write_text(text)
        print('generated', len(files), 'files in', PACKET_DIR)
    else:
        bad = []
        for name, text in files.items():
            p = PACKET_DIR / name
            if not p.exists() or p.read_text() != text:
                bad.append(name)
        if bad:
            print('STALE:', ', '.join(sorted(bad)))
            return 1
        print('check ok:', len(files), 'files match regeneration')
    return 0


if __name__ == '__main__':
    sys.exit(main())
