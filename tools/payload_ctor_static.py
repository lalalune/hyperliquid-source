#!/usr/bin/env python3
"""Pin the RE-015 payload constructor 0x4741180 in node 115.

Question (one of the open edges carried by the entry-tag-consumers
packet RE-015-node115-entry-tag-consumers / PR #2696): the payload
constructor body 0x4741180 -- what does it build, field by field,
from which inputs; where does the constructed payload go (who
stores/reads the pointer afterwards)?

The packet pins: (1) the ctor's sole direct call site is inside
its only caller, the refcount wrap ctor 0x4742470 (site 0x474248e),
which passes rdi = a 0x68-byte stack temp in its own frame,
rsi = the 0x50-byte source struct pointer it received unchanged,
rdx = 1, rcx = 0x6494c78 (a .data.rel.ro table pointer); (2) the
source struct is three Vec headers plus a head word: +0x00 scalar,
Vec A {cap +0x08, ptr +0x10, len +0x18} of 0x18-byte elements,
Vec B {cap +0x20, ptr +0x28, len +0x30} of 0x40-byte elements,
Vec C {cap +0x38, ptr +0x40, len +0x48} of 0x40-byte elements;
(3) phase 1 builds a lookup collection at [rsp+0x1b0] from a
Vec B iterator via helper 0x4747a70 (boundary); (4) phase 2 maps
Vec A through helper 0x4749d80 (boundary) into a caller-allocated
len*8 buffer and assembles the 0x40-byte head struct S:
S+0x00 = source +0x00, S+0x08 = len_A, S+0x10 = the mapped buffer,
S+0x18 = the helper-updated slot word (initialised 0), and
S+0x20..0x40 = the 32-byte static block at 0x6494c58, whose only
nonzero relocated word is the table pointer 0x450150;
(5) phase 3 sorts Vec C's buffer in place when len_C >= 2 (direct
small-sort 0x474ee70 below 21 elements, the function behind slot
0x64eaf68 = 0x47483e0 at 21 or more), then walks Vec C at 0x40
stride: an element whose first word is 6 TERMINATES the walk;
every other element is copied verbatim to a stack record, its
nested Vec {cap +0x20, ptr +0x28, len +0x30} of 0x18-byte
elements is mapped through the twin-shaped helper 0x4749f70
(boundary) into a len*8 buffer, and the insert helper 0x4741960
(boundary) merges it into S with the element's +0x10/+0x18 words,
its +0x38 low byte and its first word as arguments; the copied
record's inner buffers are freed per element through the dealloc
slot; (6) post-loop the Vec C header snapshot is dropped via
0x4753770 (boundary), the collection buffer is freed if its
capacity word is nonzero, helper 0x47534b0 (boundary) builds a
0x18-byte tail T from a Vec B descriptor {ptr, ptr, cap, end},
and the 0x68-byte payload is written to the out pointer:
out+0x00..0x40 = S, out+0x40..0x58 = T, out+0x58 = the rdx
argument verbatim, out+0x60 = the rcx argument verbatim;
(7) the source is consumed on the success path: every Vec A
element's inner Vec buffer is freed, then Vec A's own buffer is
freed if cap_A is nonzero; no free of the Vec B or Vec C buffers
appears in the body after their uses (Vec C's header snapshot
drop and Vec B's descriptor consumption are the recorded
disposals); (8) storage after the ctor is the wrap ctor only:
it prefixes refcount words {1, 1}, allocates 0x78 bytes, copies
header + payload into the heap object (payload at heap+0x10),
allocates a 0x18-byte node {header pair, payload pointer at
+0x10} and returns the node pointer.  Static evidence only;
no captured code is executed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from elf_index import sections
from fde_extents import fde_extents
from foundation_millis import decode_export, require

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'

OWNERS = {
    'payload_ctor': (
        0x4741180, 0x4741869,
        '8b5d5c27780fad807407377de2a30320bd15ad6a8902c960b9d0f5ccb4955e6a'),
    'arc_wrap_ctor': (
        0x4742470, 0x4742595,
        'fe91e95a97ff89e4df3823200e2973aeb23dd05dabf5737d48ce10a74798ef9c'),
}
BOUNDARIES = {
    'collect_from_vec_b': (
        0x4747a70, 0x4747b8c,
        '94e2a7361dea19622e98cd267c3079c6f5ef77aaf99c24a6af8c1692a8a1a734'),
    'map_vec_a': (
        0x4749d80, 0x4749f6e,
        '013503c907293d54e1826ea124ba61578b152e6b9ae6abb2655e19a8b0d714e1'),
    'map_nested_vec': (
        0x4749f70, 0x474a15e,
        'ea0826a03cce2cdafa2284acb2eb19257ce802723a71087246eb6ee88717597c'),
    'insert_into_head': (
        0x4741960, 0x4742124,
        '19ab10dcba77aea7e558737bddc7bace985b7d49bc254b69d731e23bb805136d'),
    'small_sort': (
        0x474ee70, 0x474ef61,
        'c10705ca00e108908e051353b7469c2317002ed94d09b823f0443c3ed1a65fa1'),
    'large_sort': (
        0x47483e0, 0x47484fb,
        '12c45f1ed09a4c81a65e8e496ab9e94a3b96ce60bde0aef67e60bd5dc02cb1f1'),
    'drop_vec_c_snapshot': (
        0x4753770, 0x4753864,
        '95719dc118a1c123f82dd721aeba0f0488383549aa9e0cedeb045c851c246e98'),
    'build_vec_b_tail': (
        0x47534b0, 0x47536bf,
        '6b363d437328781c2760591acf6c594fc661ac13daa401668d858bf1892117b6'),
    'collection_drop': (
        0x4742810, 0x474284b,
        'c3e2db799db8445cc9b10c4d52f66d1d74d14c401d723c1031396be43445ff01'),
    'registrar': (
        0x474f6a0, 0x474f7ff,
        'a26fb8c2033f2f6c6242755b86e5377a13bce19b1459d1761ddf9b56c8132c1e'),
}

CTOR_PINS = {
    'len_b_load': (0x47411a7, b'H\x8bn0'),
    'len_c_load': (0x47411bf, b'H\x8bFH'),
    'const_block_load': (0x47412f0, b'\x0f\x10\x05a9\xd5\x01'),
    'len_c_gate': (0x4741328, b'I\x83\xfe\x02'),
    'terminator_cmp': (0x47413b6, b'I\x83\xfd\x06'),
    'out_tail_load': (0x4741663,
                      b'\x0f\x10\x84$\x00\x02\x00\x00'),
    'out_rdx_store': (0x474167b,
                      b'H\x8b\x84$\x88\x00\x00\x00'),
    'out_rcx_store': (0x4741687,
                      b'H\x8b\x84$\x90\x00\x00\x00'),
}
CTOR_DIRECT_CALLS = {
    'collect_call': (0x4741216, 0x4747a70),
    'map_a_call': (0x47412c9, 0x4749d80),
    'map_nested_call': (0x4741495, 0x4749f70),
    'insert_call': (0x47414e0, 0x4741960),
    'drop_c_call': (0x474156f, 0x4753770),
    'build_b_call': (0x4741633, 0x47534b0),
    'small_sort_call': (0x4741715, 0x474ee70),
}
CTOR_SLOT_CALLS = {
    'alloc_call_a': (0x474125e, 0x64df480),
    'alloc_err_call_a': (0x4741271, 0x64df498),
    'large_sort_call': (0x4741746, 0x64eaf68),
}
WRAP_PINS = {
    'refcount_store': (0x4742493,
                       b'H\xc7\x04$\x01\x00\x00\x00'),
    'alloc78': (0x47424a4, b'\xbfx\x00\x00\x00'),
    'payload_ptr_off': (0x47424fe, b'H\x83\xc0\x10'),
    'alloc18': (0x4742518, b'\xbf\x18\x00\x00\x00'),
    'node_payload_store': (0x474252d, b'H\x89H\x10'),
    'one_edx': (0x4742486, b'\xba\x01\x00\x00\x00'),
}
WRAP_DIRECT_CALLS = {
    'ctor_call': (0x474248e, 0x4741180),
}
WRAP_LEAS = {
    'table_arg': (0x474247f, 0x6494c78),
}

SLOT_BINDINGS_WANTED = {
    'alloc': 0x64df480, 'alloc_error': 0x64df498,
    'dealloc': 0x64df4a0, 'large_sort': 0x64eaf68,
    'arc_wrap': 0x64eaf70, 'global_cell': 0x64eaf08,
    'static_table': 0x6494c58, 'registrar': 0x64e1488,
}
EXPECTED_BINDINGS = {
    'alloc': '0x6355830', 'alloc_error': '0x141e264',
    'dealloc': '0x635de30', 'large_sort': '0x47483e0',
    'arc_wrap': '0x4742470', 'global_cell': '0x64ffef8',
    'static_table': '0x450150', 'registrar': '0x474f6a0',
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
    _exact_dict(BOUNDARIES, "boundaries")
    _exact_pinned(BOUNDARIES, "boundaries")
    _exact_dict(CTOR_DIRECT_CALLS, "ctor direct calls")
    _exact_pinned(CTOR_DIRECT_CALLS, "ctor direct calls")
    _exact_dict(CTOR_PINS, "ctor pins")
    _exact_pinned(CTOR_PINS, "ctor pins")
    _exact_dict(CTOR_SLOT_CALLS, "ctor slot calls")
    _exact_pinned(CTOR_SLOT_CALLS, "ctor slot calls")
    _exact_dict(EXPECTED_BINDINGS, "expected bindings")
    _exact_pinned(EXPECTED_BINDINGS, "expected bindings")
    _exact_dict(OWNERS, "owners")
    _exact_pinned(OWNERS, "owners")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_dict(SLOT_BINDINGS_WANTED, "slot bindings wanted")
    _exact_pinned(SLOT_BINDINGS_WANTED, "slot bindings wanted")
    _exact_path(TARGET, "target")
    _exact_list(WINDOWS, "windows")
    _exact_pinned(WINDOWS, "windows")
    _exact_dict(WRAP_DIRECT_CALLS, "wrap direct calls")
    _exact_pinned(WRAP_DIRECT_CALLS, "wrap direct calls")
    _exact_dict(WRAP_LEAS, "wrap leas")
    _exact_pinned(WRAP_LEAS, "wrap leas")
    _exact_dict(WRAP_PINS, "wrap pins")
    _exact_pinned(WRAP_PINS, "wrap pins")

def read(data, va, n):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(n, "n", 1 << 128, -(1 << 128))
    for s in sections(data):
        if s['type'] != 8 and s['address'] <= va < s['address'] + s['size']:
            off = s['offset'] + va - s['address']
            if off + n > s['offset'] + s['size']:
                break
            return off, data[off:off + n]
    raise ValueError(f'unmapped {va:#x}')


def _pin(data, site, expected, label):
    _exact_data(data)
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    if type(expected) is not bytes or not expected:
        raise ValueError("expected must be exact nonempty bytes")
    _exact_str(label, "label")
    if read(data, site, len(expected))[1] != expected:
        raise ValueError(f'{label} changed')


def _pins(data, table, role):
    _exact_data(data)
    _exact_pin_table(table)
    _exact_str(role, "role")
    for label, (site, expected) in table.items():
        _pin(data, site, expected, f'{role} {label}')


def _slot_call(data, site, slot, label):
    _exact_data(data)
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_int(slot, "slot", 1 << 128, -(1 << 128))
    _exact_str(label, "label")
    raw = read(data, site, 6)[1]
    require(raw[:2] in (b'\xff\x15', b'\xff%'),
            f'{label} is not a slot call')
    disp = struct.unpack('<i', raw[2:])[0]
    require(site + 6 + disp == slot, f'{label} slot changed')


def _direct_call(data, site, target, label):
    _exact_data(data)
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    _exact_str(label, "label")
    raw = read(data, site, 5)[1]
    require(raw[:1] == b'\xe8', f'{label} is not a direct call')
    rel = struct.unpack('<i', raw[1:])[0]
    require(site + 5 + rel == target, f'{label} target changed')


def _lea(data, site, target, label):
    _exact_data(data)
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    _exact_str(label, "label")
    raw = read(data, site, 7)[1]
    disp = struct.unpack('<i', raw[3:])[0]
    require(site + 7 + disp == target, f'{label} target changed')


def _relocations(data):
    _exact_data(data)
    s = next(s for s in sections(data) if s['name'] == '.rela.dyn')
    out = {}
    for off in range(s['offset'], s['offset'] + s['size'], 24):
        offset, info, addend = struct.unpack_from('<QQq', data, off)
        out[offset] = {'type': info & 0xffffffff,
                       'symbol': info >> 32, 'addend': addend}
    return out


def slot_bindings(data):
    _exact_data(data)
    _exact_tables()
    rel = _relocations(data)
    out = {}
    for name, slot in SLOT_BINDINGS_WANTED.items():
        entry = rel[slot]
        out[name] = {'slot': hex(slot), 'type': entry['type'],
                     'addend': hex(entry['addend'])}
        if out[name]['addend'] != EXPECTED_BINDINGS[name]:
            raise ValueError(f'slot binding {name} changed')
    return out


def direct_call_census(data, targets):
    _exact_data(data)
    _exact_targets(targets)
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    raw = data[text['offset']:text['offset'] + text['size']]
    base = text['address']
    found = {t: [] for t in targets}
    for i in range(len(raw) - 5):
        if raw[i] == 0xe8:
            disp = struct.unpack_from('<i', raw, i + 1)[0]
            tgt = base + i + 5 + disp
            if tgt in found:
                found[tgt].append(base + i)
    return {hex(k): [hex(x) for x in v] for k, v in found.items()}


def static_block(data):
    _exact_data(data)
    _exact_tables()
    rel = _relocations(data)
    words = []
    for i in range(4):
        va = 0x6494c58 + 8 * i
        raw = struct.unpack('<Q', read(data, va, 8)[1])[0]
        if va in rel and rel[va]['type'] == 8:
            raw = rel[va]['addend']
        words.append(hex(raw))
    return {'address': '0x6494c58', 'words_after_relocation': words}


def analyze(data):
    _exact_data(data)
    _exact_tables()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('wrong node115 capture')
    _pins(data, CTOR_PINS, 'payload_ctor')
    for label, (site, target) in CTOR_DIRECT_CALLS.items():
        _direct_call(data, site, target, f'payload_ctor {label}')
    for label, (site, slot) in CTOR_SLOT_CALLS.items():
        _slot_call(data, site, slot, f'payload_ctor {label}')
    _pins(data, WRAP_PINS, 'arc_wrap_ctor')
    for label, (site, target) in WRAP_DIRECT_CALLS.items():
        _direct_call(data, site, target, f'arc_wrap_ctor {label}')
    for label, (site, target) in WRAP_LEAS.items():
        _lea(data, site, target, f'arc_wrap_ctor {label}')
    bindings = slot_bindings(data)
    census = direct_call_census(data, (0x4741180, 0x4742470))
    if census['0x4741180'] != ['0x474248e']:
        raise ValueError('payload ctor caller census changed')
    if census['0x4742470'] != []:
        raise ValueError('wrap ctor gained a direct caller')
    block = static_block(data)
    if block['words_after_relocation'] != ['0x450150', '0x0', '0x0', '0x0']:
        raise ValueError('static block changed')
    _, fs, _ = fde_extents(data)
    fdes = {(f['start'], f['end']): f for f in fs}

    def frame_records(a, b, sha, role):
        if (a, b) not in fdes:
            raise ValueError(f'{role} scope FDE changed')
        offset, raw = read(data, a, b - a)
        digest = hashlib.sha256(raw).hexdigest()
        if digest != sha:
            raise ValueError(f'{role} body changed')
        records = {}
        for kind in ['fde', 'cie']:
            va = fdes[(a, b)][kind]
            n = struct.unpack('<I', read(data, va, 4)[1])[0] + 4
            records[kind] = {'va': hex(va),
                             'bytes_hex': read(data, va, n)[1].hex()}
        return {'role': role, 'start': hex(a), 'end': hex(b),
                'file_offset': hex(offset), 'bytes': b - a,
                'sha256': digest, 'frames': records}

    owners = [frame_records(a, b, sha, role)
              for role, (a, b, sha) in OWNERS.items()]
    boundaries = [frame_records(a, b, sha, role)
                  for role, (a, b, sha) in BOUNDARIES.items()]
    return {
        'target_sha256': SHA,
        'owners': owners,
        'boundaries': boundaries,
        'slot_bindings': bindings,
        'direct_call_census': census,
        'static_block': block,
        'source_layout': {
            'size': '0x50',
            'fields': [
                {'offset': '0x00', 'role': 'head scalar -> S+0x00'},
                {'offset': '0x08', 'role': 'Vec A capacity'},
                {'offset': '0x10', 'role': 'Vec A pointer (0x18-byte elements)'},
                {'offset': '0x18', 'role': 'Vec A length -> S+0x08'},
                {'offset': '0x20', 'role': 'Vec B capacity'},
                {'offset': '0x28', 'role': 'Vec B pointer (0x40-byte elements)'},
                {'offset': '0x30', 'role': 'Vec B length'},
                {'offset': '0x38', 'role': 'Vec C capacity'},
                {'offset': '0x40', 'role': 'Vec C pointer (0x40-byte elements)'},
                {'offset': '0x48', 'role': 'Vec C length'},
            ],
        },
        'payload_layout': {
            'size': '0x68',
            'fields': [
                {'offset': '0x00', 'role': 'head struct S (0x40 bytes, see phases)'},
                {'offset': '0x40', 'role': 'tail T from Vec B descriptor (0x18 bytes)'},
                {'offset': '0x58', 'role': 'rdx argument verbatim (sole caller passes 1)'},
                {'offset': '0x60', 'role': 'rcx argument verbatim (sole caller passes 0x6494c78)'},
            ],
            'head_struct_S': [
                {'offset': '0x00', 'role': 'source +0x00'},
                {'offset': '0x08', 'role': 'Vec A length'},
                {'offset': '0x10', 'role': 'mapped Vec A buffer (len*8 bytes)'},
                {'offset': '0x18', 'role': 'map helper slot word (initialised 0)'},
                {'offset': '0x20', 'role': 'static table pointer 0x450150'},
                {'offset': '0x28', 'role': '0'},
                {'offset': '0x30', 'role': '0'},
                {'offset': '0x38', 'role': '0'},
            ],
        },
        'phases': [
            'collect: Vec B iterator {ptr, end} -> collection at [rsp+0x1b0] via 0x4747a70',
            'map A: iterator {ptr_A, end_A, &collection} -> 0x4749d80 fills len_A*8 buffer',
            'sort C in place if len_C >= 2: 0x474ee70 (<21) or slot 0x64eaf68 -> 0x47483e0 (>=21)',
            'walk C: element word0 == 6 terminates; else copy element, map nested Vec via 0x4749f70, insert via 0x4741960',
            'post: drop C snapshot via 0x4753770, free collection buffer, build tail via 0x47534b0, write out 0x68 bytes',
            'consume: free every Vec A element inner buffer, then Vec A buffer if cap_A != 0',
        ],
        'storage_after': [
            'wrap ctor prefixes refcount words {1, 1} at its frame +0x00',
            'wrap ctor allocates 0x78 bytes and copies header+payload; payload at heap+0x10',
            'wrap ctor allocates a 0x18-byte node; node+0x10 = heap+0x10 (payload pointer)',
            'wrap ctor returns the node pointer in rax; no other access to the stack temp between ctor return and the heap copy',
        ],
        'verdict': (
            'The payload ctor consumes the 0x50-byte source struct '
            '(head word + three Vecs) and builds a 0x68-byte payload: '
            'a 0x40-byte head struct assembled from the head word, '
            'the mapped Vec A and per-element inserts from Vec C '
            '(terminated by a word0==6 element, after an in-place '
            'sort), a 0x18-byte tail built from the Vec B '
            'descriptor, and the caller\'s rdx/rcx arguments stored '
            'verbatim. Its sole caller, the wrap ctor, moves the '
            'payload into a refcounted 0x78-byte heap object at '
            '+0x10 and returns a 0x18-byte node pointing at it.'),
    }


def _objdump(path, start, end):
    _exact_path_or_text(path, "path")
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _exact_int(end, "end", 1 << 128, -(1 << 128))
    return subprocess.check_output(
        ['objdump', '-d', '-M', 'intel', '--insn-width=16',
         f'--start-address={start:#x}', f'--stop-address={end:#x}',
         str(path)]).decode('utf-8')


WINDOWS = [
    ('payload_ctor_objdump.txt', 0x4741180, 0x4741869,
     [s for s, _ in CTOR_PINS.values()]
     + [s for s, _ in CTOR_DIRECT_CALLS.values()]
     + [s for s, _ in CTOR_SLOT_CALLS.values()]),
    ('arc_wrap_ctor_objdump.txt', 0x4742470, 0x4742595,
     [s for s, _ in WRAP_PINS.values()]
     + [s for s, _ in WRAP_DIRECT_CALLS.values()]
     + [s for s, _ in WRAP_LEAS.values()]),
]


def generate(binary, output):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    data = Path(binary).read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('wrong node115 capture')
    report = analyze(data)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
            dir=output, suffix='.elf', delete=False) as handle:
        handle.write(data)
        snapshot = Path(handle.name)
    try:
        native = subprocess.check_output(
            ['readelf', '--debug-dump=frames-interp',
             str(snapshot)]).decode('utf-8')
        lines = []
        for role, (a, b, _) in list(OWNERS.items()) + \
                list(BOUNDARIES.items()):
            rows = [l for l in native.splitlines()
                    if f'pc={a:016x}..{b:016x}' in l]
            if len(rows) != 1:
                raise ValueError('native FDE disagreement')
            lines.extend(rows)
        for name, start, end, sites in WINDOWS:
            asm = _objdump(snapshot, start, end)
            ins = decode_export(asm, start, end,
                                read(data, start, end - start)[1])
            if not set(sites) <= set(ins):
                raise ValueError(f'{name} evidence site not a '
                                 'native instruction start')
            (output / name).write_bytes(
                asm.replace(str(snapshot),
                            '<authenticated-node115>').encode('utf-8'))
    finally:
        snapshot.unlink()
    (output / 'frames.txt').write_bytes(
        ('\n'.join(lines) + '\n').encode('utf-8'))
    (output / 'records.json').write_bytes(
        (json.dumps(report, indent=2) + '\n').encode('utf-8'))
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary', type=Path, default=TARGET)
    p.add_argument('--output', type=Path,
                   default=ROOT / 'work/payload-ctor115')
    args = p.parse_args()
    report = generate(args.binary, args.output)
    print(json.dumps({'functions': len(report['owners']),
                      'bytes': sum(x['bytes'] for x in report['owners']),
                      'executed': False}))
