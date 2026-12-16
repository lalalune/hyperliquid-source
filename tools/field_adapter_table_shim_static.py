#!/usr/bin/env python3
"""RE-014: digest-bound node115 field-adapter table shim 0x168aa10."""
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
PACKET=ROOT/'research/work-items/RE-014-node115-field-adapter-table-shim'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OWNER=(0x168aa10,0x168aa23,'1e45d7cc5bb1bb477901c86a4259ef3edefc85c705a1302c1de97345edacde82')
TABLE=0x64078f8
HEADER_WORDS=(0,0x18,0x8)
SLOTS={24:0x1686bd0,32:0x1686b70,40:0x168aa10}
SLOT_ROLES={24:'bulk piece callee, qualified by the merged RE-014 newline packet',
            32:'byte-arm callee, qualified by the RE-014 field-adapter byte-arm packet',
            40:'argument-shifting shim, qualified by this packet'}
TAIL_SLOT=0x64df6f0
TAIL_TARGET=0x1680500
LIMITS=('Only the shim\'s own 19 bytes are qualified. The transformation is stated for the '
 'six integer/pointer argument registers of the System V AMD64 calling convention; the '
 'shim writes no stack slot, adjusts no stack pointer and, because mov/lea/indirect-jmp '
 'modify no flags, hands the entry flags to the tail target unchanged. What 0x1680500 '
 'computes with (argument 1, the adapter table, argument 2, argument 3, argument 5, '
 'argument 6), which callers invoke the shim through the table with which argument '
 'values, the fate of the caller\'s fourth argument beyond its overwrite here, and any '
 'nominal type for the table or the arguments remain unestablished. The adapter table, '
 'its header words and the tail slot binding are pinned context, not counted as '
 'recovered function bytes. The sibling callees at table+24 and table+32 are qualified '
 'by the merged RE-014 newline packet and the RE-014 field-adapter byte-arm packet '
 'and are cited context, not re-derived. No captured code executed.')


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
    _exact_tuple(HEADER_WORDS, "header words")
    _exact_pinned(HEADER_WORDS, "header words")
    _exact_str(LIMITS, "limits")
    _exact_tuple(OWNER, "owner")
    _exact_pinned(OWNER, "owner")
    _exact_str(SHA, "sha")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_dict(SLOT_ROLES, "slot roles")
    _exact_pinned(SLOT_ROLES, "slot roles")
    _exact_int(TABLE, "table", 1 << 512, -(1 << 512))
    _exact_int(TAIL_SLOT, "tail slot", 1 << 512, -(1 << 512))
    _exact_int(TAIL_TARGET, "tail target", 1 << 512, -(1 << 512))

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
    by_addend={}
    addend_field={}
    blob=data[sec['offset']:sec['offset']+sec['size']]
    for index,(a,i,v) in enumerate(struct.iter_unpack('<QQq',blob)):
        by_offset.setdefault(a,[]).append((i,v))
        by_addend.setdefault(v,[]).append(a)
        if a in (TABLE+40,TAIL_SLOT):
            addend_field[a]=sec['offset']+index*24+16
    return by_offset,by_addend,addend_field


def _pin(body,base,va,hexbytes,what):
    _exact_image_data(body, "body")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(hexbytes, "hexbytes")
    _exact_str(what, "what")
    off=va-base;want=bytes.fromhex(hexbytes)
    if body[off:off+len(want)]!=want:
        raise ValueError(f'shim {what} changed')


def shim_constants(body):
    _exact_image_data(body, "body")
    base=OWNER[0]
    if len(body)!=OWNER[1]-OWNER[0]:
        raise ValueError('shim body extent changed')
    _pin(body,base,0x168aa10,'4889d1','argument 3 to 4 shift')
    _pin(body,base,0x168aa13,'4889f2','argument 2 to 3 shift')
    _pin(body,base,0x168aa16,'488d35','table insertion opcode')
    if 0x168aa1d+struct.unpack_from('<i',body,9)[0]!=TABLE:
        raise ValueError('shim table insertion reference changed')
    _pin(body,base,0x168aa1d,'ff25','tail jump opcode')
    if 0x168aa23+struct.unpack_from('<i',body,15)[0]!=TAIL_SLOT:
        raise ValueError('shim tail jump slot changed')
    return {'inserted_table':TABLE,'tail_slot':TAIL_SLOT}


def transform(a1,a2,a3,a4,a5,a6):
    """Pinned argument transformation of 0x168aa10.

    The values are the six argument registers at shim entry
    (rdi, rsi, rdx, rcx, r8, r9). The return maps each register at the
    tail jump to the value it then holds: rdi is forwarded unchanged,
    rsi is replaced by the adapter table, rdx takes the entry rsi,
    rcx takes the entry rdx, and r8/r9 pass through. The entry rcx
    value is overwritten by the shift and reaches no register.
    """
    if type(a1) is bool or type(a1) is float or (isinstance(a1, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a1) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("a1 must be exact")
    if type(a2) is bool or type(a2) is float or (isinstance(a2, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a2) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("a2 must be exact")
    if type(a3) is bool or type(a3) is float or (isinstance(a3, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a3) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("a3 must be exact")
    if type(a4) is bool or type(a4) is float or (isinstance(a4, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a4) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("a4 must be exact")
    if type(a5) is bool or type(a5) is float or (isinstance(a5, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a5) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("a5 must be exact")
    if type(a6) is bool or type(a6) is float or (isinstance(a6, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a6) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("a6 must be exact")
    return {'rdi':a1,'rsi':TABLE,'rdx':a2,'rcx':a3,'r8':a5,'r9':a6}


def argument_rows():
    def render(out):
        return {k:(hex(v) if isinstance(v,int) else v) for k,v in out.items()}
    rows=[{'inputs':['a1','a2','a3','a4','a5','a6'],
           'outputs':render(transform('a1','a2','a3','a4','a5','a6'))}]
    marks=[0x1111111111111111,0x2222222222222222,0x3333333333333333,
           0x4444444444444444,0x5555555555555555,0x6666666666666666]
    rows.append({'inputs':[hex(m) for m in marks],
                 'outputs':render(transform(*marks))})
    return rows


def direct_refs(data,opcode):
    _exact_image_data(data, "data")
    _exact_int(opcode, "opcode", 1 << 512, -(1 << 512))
    text=next(s for s in sections(data) if s['name']=='.text')
    body=data[text['offset']:text['offset']+text['size']];base=text['address']
    count=0;index=body.find(bytes([opcode]))
    while index!=-1:
        if base+index+5+struct.unpack_from('<i',body,index+1)[0]==OWNER[0]:
            count+=1
        index=body.find(bytes([opcode]),index+1)
    return count


def raw_va_occurrences(data,expected_field_offset):
    _exact_image_data(data, "data")
    _exact_int(expected_field_offset, "expected_field_offset", 1 << 512, -(1 << 512))
    needle=struct.pack('<Q',OWNER[0]);hits=[]
    for s in sections(data):
        if s['type']==8 or not s['size']:
            continue
        chunk=data[s['offset']:s['offset']+s['size']]
        index=chunk.find(needle)
        while index!=-1:
            hits.append(s['offset']+index)
            index=chunk.find(needle,index+1)
    if hits!=[expected_field_offset]:
        raise ValueError('shim raw reference changed')
    return len(hits)


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    _,fs,_=fde_extents(data);fdes={(f['start'],f['end']):f for f in fs}
    if (OWNER[0],OWNER[1]) not in fdes:
        raise ValueError('shim FDE changed')
    offset,body=read(data,OWNER[0],OWNER[1]-OWNER[0])
    shim_constants(body)
    if hashlib.sha256(body).hexdigest()!=OWNER[2]:
        raise ValueError('shim body changed')
    by_offset,by_addend,addend_field=relocations(data)
    for slot,target in SLOTS.items():
        if by_offset.get(TABLE+slot)!=[(8,target)]:
            raise ValueError('adapter table relocation changed')
    if by_offset.get(TAIL_SLOT)!=[(8,TAIL_TARGET)]:
        raise ValueError('shim tail slot relocation changed')
    header=struct.unpack_from('<3Q',read(data,TABLE,24)[1],0)
    if tuple(header)!=HEADER_WORDS:
        raise ValueError('adapter table header changed')
    if struct.unpack_from('<3Q',read(data,TABLE+24,24)[1],0)!=(0,0,0):
        raise ValueError('adapter table inline pointer changed')
    if direct_refs(data,0xe8)!=0:
        raise ValueError('shim direct caller appeared')
    if direct_refs(data,0xe9)!=0:
        raise ValueError('shim direct jump appeared')
    refs=by_addend.get(OWNER[0],[])
    if refs!=[TABLE+40]:
        raise ValueError('shim relocation reference changed')
    occurrences=raw_va_occurrences(data,addend_field[TABLE+40])
    frames={}
    for kind in ['fde','cie']:
        va=fdes[(OWNER[0],OWNER[1])][kind];n=struct.unpack('<I',read(data,va,4)[1])[0]+4
        frames[kind]={'va':hex(va),'bytes_hex':read(data,va,n)[1].hex()}
    owner={'role':'adapter_table_shim','start':hex(OWNER[0]),'end':hex(OWNER[1]),
           'file_offset':hex(offset),'bytes':OWNER[1]-OWNER[0],'sha256':OWNER[2],'frames':frames}
    table={'va':hex(TABLE),'header_words':[hex(w) for w in HEADER_WORDS],
           'slots':[{'offset':slot,'slot':hex(TABLE+slot),'target':hex(SLOTS[slot]),
                     'status':SLOT_ROLES[slot]} for slot in sorted(SLOTS)]}
    transformation={'moves':[{'site':'0x168aa10','bytes':'4889d1',
                              'from':'rdx (argument 3)','to':'rcx (argument 4)'},
                             {'site':'0x168aa13','bytes':'4889f2',
                              'from':'rsi (argument 2)','to':'rdx (argument 3)'}],
                    'insertion':{'site':'0x168aa16','bytes':'488d35dbced704',
                                 'register':'rsi (argument 2)','value':hex(TABLE),
                                 'identity':'the adapter table that holds this shim at +40'},
                    'forwarded_unchanged':['rdi (argument 1)','r8 (argument 5)','r9 (argument 6)'],
                    'overwritten':['rcx: the entry argument 4 value is replaced by argument 3 '
                                   'and reaches no register at the tail jump'],
                    'stack':'rsp unchanged; no stack slot is read or written; stack-passed '
                            'arguments keep their entry offsets for the tail target',
                    'flags':'mov, lea and the indirect jmp modify no flags; the tail target '
                            'inherits the shim entry flag state'}
    tail={'jump_site':'0x168aa1d','bytes':'ff25cd4ce504','slot':hex(TAIL_SLOT),
          'target':hex(TAIL_TARGET),'relocation_type':8,
          'note':'the target body is the next link and is not qualified by this packet'}
    return {'target_sha256':SHA,'owner':owner,'adapter_table':table,
            'transformation':transformation,'argument_rows':argument_rows(),'tail':tail,
            'census':{'direct_callers':0,'direct_jumps':0,
                      'relocation_references':[hex(TABLE+40)],
                      'raw_va_occurrences':occurrences},
            'captured_code_executed':False,'limits':LIMITS}


def generate(binary,output):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    data=binary.read_bytes()
    if len(data)!=105896032 or hashlib.sha256(data).hexdigest()!=SHA:
        raise ValueError('expected pinned node115')
    report=analyze(data);output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        snapshot=Path(directory)/'node115.elf';snapshot.write_bytes(data)
        native=subprocess.check_output(['readelf','-wf',str(snapshot)],text=True)
        rows=[l for l in native.splitlines() if f'pc={OWNER[0]:016x}..{OWNER[1]:016x}' in l]
        if len(rows)!=1:
            raise ValueError('native shim FDE disagreement')
        asm=subprocess.check_output(['objdump','-d','-M','intel','--insn-width=16',
            f'--start-address={OWNER[0]:#x}',f'--stop-address={OWNER[1]:#x}',str(snapshot)],text=True)
        ins=decode_export(asm,OWNER[0],OWNER[1],read(data,OWNER[0],OWNER[1]-OWNER[0])[1])
        required=[0x168aa10,0x168aa13,0x168aa16,0x168aa1d]
        if not set(required)<=set(ins):
            raise ValueError('shim evidence site not native instruction start')
        (output/'shim.objdump.txt').write_bytes(asm.replace(str(snapshot),'<authenticated-node115>').encode('utf-8'))
        (output/'frames.txt').write_bytes((rows[0]+'\n').encode('utf-8'))
    (output/'records.json').write_bytes((json.dumps(report,indent=2)+'\n').encode('utf-8'))
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=Path,default=TARGET)
    p.add_argument('--output',type=Path,default=ROOT/'work/field-adapter-table-shim')
    args=p.parse_args();report=generate(args.binary,args.output)
    print(json.dumps({'functions':1,'bytes':report['owner']['bytes'],'executed':False}))
