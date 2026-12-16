#!/usr/bin/env python3
"""RE-015: digest-bound node115 descriptor table method 0x141e8f0 of the flag-group chain."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from artifacts import ROOT
from elf_index import sections
from fde_extents import fde_extents
from foundation_millis import decode_export

TARGET=ROOT/'artifacts/node/115/hl-node'
PACKET=ROOT/'research/work-items/RE-015-node115-table-method'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OWNERS={
 'table_method':(0x141e8f0,0x141e951,'cca62c47ceefd6b3d4ae5288e6a18da83949305483fcd284be4e52b1c701f712')}
BOUNDARIES={
 'grow':(0x141c980,0x141c9f2,'0d7d86caca16b63ec8781e212843d490b18b5981ac4dac000e961a18466ee6a7'),
 'table_word0_function':(0x141c960,0x141c975,'eea4768c2b16bea6910e54a26dcd08e2d71bd752f0a15e5af7d7dba25ed1f99d')}
METHOD=0x141e8f0
GROW=0x141c980
# The chain's consumer descriptor table: a 32-byte block in
# .data.rel.ro. Two of its words are link-time constants held in the
# file (+0x8 = 0x18, +0x10 = 8); the other two are zero in the file
# and filled at load by R_X86_64_RELATIVE relocations whose addends
# are the word targets (+0x0 -> 0x141c960, +0x18 -> the method).
# Exactly one relocation slot in the whole binary carries the
# method as its addend.
TABLE=0x63f3d50
TABLE_SECTION='.data.rel.ro'
TABLE_WORDS=[
 {'offset':0,'file_value':0,'relocation':{'type':8,'addend':0x141c960}},
 {'offset':8,'file_value':0x18,'relocation':None},
 {'offset':0x10,'file_value':8,'relocation':None},
 {'offset':0x18,'file_value':0,'relocation':{'type':8,'addend':0x141e8f0}}]
METHOD_SLOT=0x63f3d68
# The copy is a call through a .got slot bound by an
# R_X86_64_GLOB_DAT relocation to the dynamic symbol memcpy.
MEMCPY_SLOT=0x64df508
MEMCPY_RELOCATION=(6,7)
MEMCPY_NAME='memcpy'
# The only rip-relative references to the table in .text are two
# lea sites (descriptor construction); nothing references the
# method or its slot address directly.
TABLE_LEA_SITES=[0x141e4ad,0x141ed86]
LEA_FDES={'0x141e4ad':[0x141e3a0,0x141e538],'0x141ed86':[0x141ed80,0x141ed93]}
LIMITS=('Descriptor table method 0x141e8f0 only: the capacity/length '
 'check against the out words (+0x0 capacity, +0x8 buffer pointer, '
 '+0x10 length), the verbatim byte copy through the .got memcpy '
 'slot (0x64df508), the single length store back to out +0x10, the '
 'always-zero return byte, and the slow path that saves the string '
 'pointer, calls the grow boundary (0x141c980) with (out, current '
 'length, requested length) and rejoins the copy without '
 're-checking capacity; plus the consumer table binding at '
 '0x63f3d50, whose +0x18 word is zero in the file and filled at '
 'load by the binary\'s only R_X86_64_RELATIVE relocation carrying '
 'the method as addend (slot 0x63f3d68). The grow callee\'s body, '
 'the table word +0x0 function (0x141c960), the two lea sites\' '
 'containing bodies, the out structure\'s construction and '
 'lifetime, and every other descriptor table\'s method are NOT '
 'traced: the grow is recorded as a boundary FDE with its call '
 'site and argument registers only, since it never receives the '
 'string pointer. No captured code executed, no runtime value, '
 'indirect-call recovery beyond the pinned table word, #94 '
 'correspondence, or reconstruction gate is claimed.')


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
    _exact_dict(BOUNDARIES, "boundaries")
    _exact_pinned(BOUNDARIES, "boundaries")
    _exact_int(GROW, "grow", 1 << 512, -(1 << 512))
    _exact_dict(LEA_FDES, "lea fdes")
    _exact_pinned(LEA_FDES, "lea fdes")
    _exact_str(LIMITS, "limits")
    _exact_str(MEMCPY_NAME, "memcpy name")
    _exact_tuple(MEMCPY_RELOCATION, "memcpy relocation")
    _exact_pinned(MEMCPY_RELOCATION, "memcpy relocation")
    _exact_int(MEMCPY_SLOT, "memcpy slot", 1 << 512, -(1 << 512))
    _exact_int(METHOD, "method", 1 << 512, -(1 << 512))
    _exact_int(METHOD_SLOT, "method slot", 1 << 512, -(1 << 512))
    _exact_dict(OWNERS, "owners")
    _exact_pinned(OWNERS, "owners")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(TABLE, "table", 1 << 512, -(1 << 512))
    _exact_list(TABLE_LEA_SITES, "table lea sites")
    _exact_pinned(TABLE_LEA_SITES, "table lea sites")
    _exact_str(TABLE_SECTION, "table section")
    _exact_list(TABLE_WORDS, "table words")
    _exact_pinned(TABLE_WORDS, "table words")
    _exact_path(TARGET, "target")

def read(data,va,n):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    matches=[s for s in sections(data) if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size']]
    if len(matches)!=1:
        raise ValueError('expected one file-backed mapping')
    s=matches[0];o=s['offset']+va-s['address']
    return o,bytes(data[o:o+n])


def relocations(data):
    _exact_image_data(data, "data")
    sec=next(s for s in sections(data) if s['name']=='.rela.dyn')
    by_offset={}
    for a,i,v in struct.iter_unpack('<QQq',data[sec['offset']:sec['offset']+sec['size']]):
        by_offset.setdefault(a,[]).append((i&0xffffffff,i>>32,v))
    return by_offset


def dynsym_name(data,index):
    _exact_image_data(data, "data")
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    ds=next(s for s in sections(data) if s['name']=='.dynsym')
    st=next(s for s in sections(data) if s['name']=='.dynstr')
    name_off=struct.unpack_from('<I',data,ds['offset']+24*index)[0]
    end=data.find(b'\0',st['offset']+name_off)
    return data[st['offset']+name_off:end].decode('ascii')


def table_binding(data):
    _exact_image_data(data, "data")
    by_offset=relocations(data)
    words=[]
    for spec in TABLE_WORDS:
        slot=TABLE+spec['offset']
        _,raw=read(data,slot,8)
        file_value=struct.unpack('<Q',raw)[0]
        entries=by_offset.get(slot,[])
        if spec['relocation'] is None:
            if entries:
                raise ValueError('table binding changed')
            rel=None
        else:
            want=(spec['relocation']['type'],0,spec['relocation']['addend'])
            if entries!=[want]:
                raise ValueError('table binding changed')
            rel={'slot':hex(slot),'type':spec['relocation']['type'],
                 'type_name':'R_X86_64_RELATIVE',
                 'addend':hex(spec['relocation']['addend'])}
        if file_value!=spec['file_value']:
            raise ValueError('table word changed')
        words.append({'offset':spec['offset'],'file_value':file_value,
                      'relocation':rel})
    slots=sorted(a for a,entries in by_offset.items()
                 for (_,_,v) in entries if v==METHOD)
    if slots!=[METHOD_SLOT]:
        raise ValueError('table binding changed')
    section=next(s['name'] for s in sections(data)
                 if s['type']!=8 and s['address']<=TABLE<s['address']+s['size'])
    if section!=TABLE_SECTION:
        raise ValueError('table binding changed')
    return {'table':hex(TABLE),'section':section,'words':words,
            'method_slot':hex(METHOD_SLOT),
            'method_addend_slots':[hex(s) for s in slots]}


def memcpy_binding(data):
    _exact_image_data(data, "data")
    by_offset=relocations(data)
    entries=by_offset.get(MEMCPY_SLOT,[])
    if len(entries)!=1 or entries[0][0]!=MEMCPY_RELOCATION[0] or \
       entries[0][1]!=MEMCPY_RELOCATION[1] or entries[0][2]!=0:
        raise ValueError('memcpy binding changed')
    if dynsym_name(data,MEMCPY_RELOCATION[1])!=MEMCPY_NAME:
        raise ValueError('memcpy binding changed')
    return {'slot':hex(MEMCPY_SLOT),'section':'.got',
            'relocation_type':MEMCPY_RELOCATION[0],
            'relocation_type_name':'R_X86_64_GLOB_DAT',
            'symbol_index':MEMCPY_RELOCATION[1],'symbol':MEMCPY_NAME}


def address_as_data_count(data,va):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    sec=next(s for s in sections(data) if s['name']=='.rela.dyn')
    needle=struct.pack('<Q',va);count=0;index=data.find(needle)
    while index!=-1:
        if not (sec['offset']<=index<sec['offset']+sec['size']):
            count+=1
        index=data.find(needle,index+1)
    return count


def rip_refs(data,target):
    _exact_image_data(data, "data")
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    text=next(s for s in sections(data) if s['name']=='.text')
    body=data[text['offset']:text['offset']+text['size']];base=text['address']
    refs=[]
    pats=[]
    for rex in range(0x40,0x50):
        for op in (0x8b,0x89,0x8d):
            pats.append((bytes([rex,op]),2,7))
    for op in (0x8b,0x89,0x8d):
        pats.append((bytes([op]),1,6))
    for pat,modrm_off,length in pats:
        index=body.find(pat)
        while index!=-1:
            va=base+index
            if length==6 and index>0 and 0x40<=body[index-1]<=0x4f:
                index=body.find(pat,index+1);continue
            if body[index+modrm_off]&0xc7==0x05 and \
               va+length+struct.unpack_from('<i',body,index+modrm_off+1)[0]==target:
                refs.append(va)
            index=body.find(pat,index+1)
    return sorted(set(refs))


def reference_census(data):
    _exact_image_data(data, "data")
    text=next(s for s in sections(data) if s['name']=='.text')
    body=data[text['offset']:text['offset']+text['size']];base=text['address']
    direct=[]
    for op in (b'\xe8',b'\xe9'):
        index=body.find(op)
        while index!=-1:
            va=base+index
            if va+5+struct.unpack_from('<i',body,index+1)[0]==METHOD:
                direct.append(va)
            index=body.find(op,index+1)
    return {'method_direct':sorted(direct),
            'method_rip_relative_refs':rip_refs(data,METHOD),
            'method_address_as_data':address_as_data_count(data,METHOD),
            'table_rip_relative_refs':rip_refs(data,TABLE),
            'method_slot_rip_relative_refs':rip_refs(data,METHOD_SLOT)}


def simulate_write(capacity,current_length,source_length,events=None):
    """The method's observable contract, modelling the pinned bytes.
    (out, string pointer, length) with the out words read as
    capacity (+0x0), buffer pointer (+0x8) and length (+0x10): when
    the requested length exceeds capacity - length, the grow
    boundary is called once with (current length, requested
    length) and the copy proceeds without a second check; a
    nonzero length is then copied verbatim to buffer + length, the
    stored length advances by the requested length, and the return
    byte is always 0. The grow's own capacity arithmetic is a
    boundary and is modelled only as the event, with the length
    unchanged across it (the method reloads the same length word
    after the call)."""
    _exact_int(capacity, "capacity", 1 << 512, -(1 << 512))
    _exact_int(current_length, "current_length", 1 << 512, -(1 << 512))
    _exact_int(source_length, "source_length", 1 << 512, -(1 << 512))
    if events is not None:
        _exact_list(events, "events")
    length=current_length
    if source_length>capacity-length:
        if events is not None:
            events.append(('grow',length,source_length))
    copied=0
    if source_length!=0:
        if events is not None:
            events.append(('copy',length,source_length))
        copied=source_length
    return 0,length+source_length,copied


def _pin(body,base,va,hexbytes,what):
    _exact_image_data(body, "body")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(hexbytes, "hexbytes")
    _exact_str(what, "what")
    off=va-base;want=bytes.fromhex(hexbytes)
    if body[off:off+len(want)]!=want:
        raise ValueError(f'method {what} changed')


def _branch8(body,base,va,insn_len):
    _exact_image_data(body, "body")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(insn_len, "insn_len", 1 << 512, -(1 << 512))
    return va+insn_len+struct.unpack_from('<b',body,va-base+insn_len-1)[0]


def _call_target(body,base,va):
    _exact_image_data(body, "body")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    return va+5+struct.unpack_from('<i',body,va-base+1)[0]


def _rip_target(body,base,va,insn_len,disp_at):
    _exact_image_data(body, "body")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(insn_len, "insn_len", 1 << 512, -(1 << 512))
    _exact_int(disp_at, "disp_at", 1 << 512, -(1 << 512))
    return va+insn_len+struct.unpack_from('<i',body,disp_at-base)[0]


def method_trace(data):
    _exact_image_data(data, "data")
    start,end,_=OWNERS['table_method']
    _,body=read(data,start,end-start)
    def pin(va,hx,what): _pin(body,start,va,hx,what)
    # Argument saves: the requested length and the out pointer are
    # held in callee-saved registers across the whole body.
    pin(0x141e8fb,'4889d3','length save')
    pin(0x141e8fe,'4989fe','out save')
    # Out header reads: capacity at +0x0, length at +0x10; the
    # remaining space is capacity - length.
    pin(0x141e901,'488b07','capacity load')
    pin(0x141e904,'4c8b7f10','length load')
    pin(0x141e908,'4c29f8','remaining subtraction')
    pin(0x141e90b,'4839c2','capacity compare')
    pin(0x141e90e,'7727','grow branch')
    if _branch8(body,start,0x141e90e,2)!=0x141e937:
        raise ValueError('method grow branch changed')
    # A zero-length request skips the copy but still stores the
    # (unchanged) length and returns 0.
    pin(0x141e910,'4885db','zero length test')
    pin(0x141e913,'7410','copy skip branch')
    if _branch8(body,start,0x141e913,2)!=0x141e925:
        raise ValueError('method copy skip branch changed')
    # The copy: destination is the buffer word (+0x8) plus the
    # current length; the string pointer argument is never
    # rewritten on this path, so memcpy receives it verbatim.
    pin(0x141e915,'498b7e08','buffer load')
    pin(0x141e919,'4c01ff','destination add')
    pin(0x141e91c,'4889da','copy count move')
    pin(0x141e91f,'ff15e30b0c05','memcpy slot call')
    if _rip_target(body,start,0x141e91f,6,0x141e91f+2)!=MEMCPY_SLOT:
        raise ValueError('method memcpy slot changed')
    # The body's only store to the out structure: the advanced
    # length back to +0x10. The return byte is always 0.
    pin(0x141e925,'4901df','length advance')
    pin(0x141e928,'4d897e10','length store')
    pin(0x141e92c,'31c0','return zero')
    pin(0x141e936,'c3','return')
    # Slow path: the string pointer is saved across the grow call
    # (which receives out, the current length and the requested
    # length, never the string pointer), restored afterwards, the
    # length word reloaded, and the copy rejoined with no second
    # capacity check.
    pin(0x141e937,'4c89f7','grow out argument')
    pin(0x141e93a,'4989f4','string save')
    pin(0x141e93d,'4c89fe','grow length argument')
    pin(0x141e940,'4889da','grow request argument')
    pin(0x141e943,'e838e0ffff','grow call')
    if _call_target(body,start,0x141e943)!=GROW:
        raise ValueError('method grow call changed')
    pin(0x141e948,'4c89e6','string restore')
    pin(0x141e94b,'4d8b7e10','length reload')
    pin(0x141e94f,'ebc4','copy rejoin jump')
    if _branch8(body,start,0x141e94f,2)!=0x141e915:
        raise ValueError('method copy rejoin changed')
    return {'arguments':{'out':'rdi','string':'rsi','length':'rdx'},
            'out_layout':{'capacity':'+0x0','buffer_pointer':'+0x8',
                          'length':'+0x10'},
            'capacity_load':{'site':'0x141e901','reads':'out +0x0'},
            'length_load':{'site':'0x141e904','reads':'out +0x10'},
            'remaining':{'site':'0x141e908',
                         'computes':'capacity - length',
                         'compare':'0x141e90b',
                         'branch':'0x141e90e',
                         'branch_target':'0x141e937',
                         'taken_when':'requested length > remaining'},
            'zero_length':{'test':'0x141e910','branch':'0x141e913',
                           'skips_to':'0x141e925'},
            'copy':{'buffer_load':'0x141e915',
                    'destination':'buffer pointer + current length',
                    'destination_add':'0x141e919',
                    'count_move':'0x141e91c',
                    'call':'0x141e91f',
                    'form':'call qword ptr [rip + disp32] through the .got slot',
                    'slot':hex(MEMCPY_SLOT),
                    'arguments':{'rdi':'buffer pointer + current length',
                                 'rsi':'the string pointer argument, verbatim',
                                 'rdx':'the requested length'}},
            'length_store':{'site':'0x141e928',
                            'stores':'advanced length to out +0x10',
                            'only_store_to_out':True},
            'return':{'site':'0x141e92c','value':0,
                      'form':'xor eax, eax; the byte in AL is the result'},
            'slow_path':{'entry':'0x141e937',
                         'string_save':'0x141e93a',
                         'string_restore':'0x141e948',
                         'grow_call':'0x141e943',
                         'grow_target':hex(GROW),
                         'grow_arguments':{'rdi':'out',
                                           'rsi':'current length',
                                           'rdx':'requested length'},
                         'length_reload':'0x141e94b',
                         'rejoin':'0x141e94f',
                         'rejoin_target':'0x141e915',
                         'capacity_rechecked':False}}


def analyze(data):
    if data is not None:
        _exact_image_data(data, "data")
    binding=table_binding(data)
    memcpy=memcpy_binding(data)
    census=reference_census(data)
    if census['method_direct'] or census['method_rip_relative_refs'] or \
       census['method_address_as_data']!=0 or \
       census['table_rip_relative_refs']!=TABLE_LEA_SITES or \
       census['method_slot_rip_relative_refs']:
        raise ValueError('reference census changed')
    _,fs,_=fde_extents(data);fdes={(f['start'],f['end']):f for f in fs}
    def frame_records(a,b,sha,role):
        if (a,b) not in fdes:
            raise ValueError(f'{role} scope FDE changed')
        offset,raw=read(data,a,b-a)
        if hashlib.sha256(raw).hexdigest()!=sha:
            raise ValueError(f'{role} body changed')
        records={}
        for kind in ['fde','cie']:
            va=fdes[(a,b)][kind];n=struct.unpack('<I',read(data,va,4)[1])[0]+4
            records[kind]={'va':hex(va),'bytes_hex':read(data,va,n)[1].hex()}
        return {'role':role,'start':hex(a),'end':hex(b),
                'file_offset':hex(offset),'bytes':b-a,'sha256':sha,
                'frames':records}
    owners=[frame_records(a,b,sha,role) for role,(a,b,sha) in OWNERS.items()]
    boundaries=[frame_records(a,b,sha,role) for role,(a,b,sha) in BOUNDARIES.items()]
    return {'target_sha256':SHA,'owners':owners,
            'method':method_trace(data),
            'table_binding':binding,
            'memcpy_binding':memcpy,
            'reference_census':{'method_direct':0,
                                'method_rip_relative_refs':[],
                                'method_address_as_data':0,
                                'table_rip_relative_refs':[hex(s) for s in census['table_rip_relative_refs']],
                                'table_lea_fdes':LEA_FDES,
                                'method_slot_rip_relative_refs':[]},
            'boundaries':boundaries,
            'chain_verdict':'The descriptor table method at +0x18 for '
                            'the chain\'s consumer table (0x63f3d50) is '
                            '0x141e8f0, a byte-append writer over a '
                            '24-byte out header (capacity at +0x0, '
                            'buffer pointer at +0x8, length at +0x10). '
                            'Given (out, string pointer, length), it '
                            'copies the bytes verbatim to buffer + '
                            'length through the .got memcpy slot when '
                            'they fit in capacity - length, first '
                            'calling the grow boundary (out, current '
                            'length, requested length) when they do '
                            'not, and in both cases stores the advanced '
                            'length to out +0x10 and returns 0. The '
                            'pointer formatter\'s tail-called write of '
                            'the selected level name is exactly this '
                            'append: the name lands at the out buffer\'s '
                            'current end and the method\'s 0 is the '
                            'formatter\'s result byte.',
            'captured_code_executed':False,'limits':LIMITS}


def generate(binary,output):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    data=binary.read_bytes()
    if len(data)!=105896032 or hashlib.sha256(data).hexdigest()!=SHA:
        raise ValueError('expected pinned node115')
    report=analyze(data);output.mkdir(parents=True,exist_ok=True);lines=[]
    with tempfile.TemporaryDirectory() as directory:
        snapshot=Path(directory)/'node115.elf';snapshot.write_bytes(data)
        native=subprocess.check_output(['readelf','-wf',str(snapshot)],text=True)
        for role,(a,b,_) in list(OWNERS.items())+list(BOUNDARIES.items()):
            rows=[l for l in native.splitlines() if f'pc={a:016x}..{b:016x}' in l]
            if len(rows)!=1:
                raise ValueError('native FDE disagreement')
            lines.extend(rows)
        a,b,_=OWNERS['table_method']
        asm=subprocess.check_output(['objdump','-d','-M','intel','--insn-width=16',f'--start-address={a:#x}',f'--stop-address={b:#x}',str(snapshot)],text=True)
        ins=decode_export(asm,a,b,read(data,a,b-a)[1])
        required=[0x141e8fb,0x141e8fe,0x141e901,0x141e904,0x141e908,0x141e90b,
                  0x141e90e,0x141e910,0x141e913,0x141e915,0x141e919,0x141e91c,
                  0x141e91f,0x141e925,0x141e928,0x141e92c,0x141e936,0x141e937,
                  0x141e93a,0x141e93d,0x141e940,0x141e943,0x141e948,0x141e94b,
                  0x141e94f]
        if not set(required)<=set(ins):
            raise ValueError('method evidence site not native instruction start')
        (output/'method.objdump.txt').write_bytes(asm.replace(str(snapshot),'<authenticated-node115>').encode('utf-8'))
        # The two table lea sites must be native instruction starts
        # inside their containing FDEs (boundary decodes, not
        # retained as exports).
        for site,(fa,fb) in LEA_FDES.items():
            asm=subprocess.check_output(['objdump','-d','-M','intel','--insn-width=16',f'--start-address={fa:#x}',f'--stop-address={fb:#x}',str(snapshot)],text=True)
            starts=decode_export(asm,fa,fb,read(data,fa,fb-fa)[1])
            if int(site,16) not in starts:
                raise ValueError('table lea site not native instruction start')
    (output/'frames.txt').write_bytes(('\n'.join(lines)+'\n').encode('utf-8'))
    (output/'records.json').write_bytes((json.dumps(report,indent=2)+'\n').encode('utf-8'))
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=Path,default=TARGET)
    p.add_argument('--output',type=Path,default=ROOT/'work/table-method115')
    args=p.parse_args();report=generate(args.binary,args.output)
    print(json.dumps({'functions':len(report['owners']),'bytes':sum(x['bytes'] for x in report['owners']),'executed':False}))
