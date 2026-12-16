#!/usr/bin/env python3
"""RE-015: digest-bound node115 pointer formatter 0x15eadd0 of the flag-group chain."""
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
PACKET=ROOT/'research/work-items/RE-015-node115-pointer-formatter'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OWNERS={
 'pointer_formatter':(0x15eadd0,0x15eadff,'4e4d3a1a67401cbceb6f4bdb72d100eca0676a13fa66f9c82f73f1a6d8d8aec3')}
FORMATTER=0x15eadd0
LENGTH_TABLE=0x457fc0
POINTER_TABLE=0x46a838
# The established selection: flag byte -> (string pointer, length, bytes).
# Both tables are indexed unchecked; entries past index 3 are not part
# of either table (the length table's fifth qword is already the bytes
# of an unrelated string constant), so only these four are pinned.
SELECTIONS={
 0:(0x46a5c4,5,b'Error'),
 1:(0x459e50,4,b'Warn'),
 2:(0x45a19c,4,b'Info'),
 3:(0x46a5c9,5,b'Debug')}
LEA_SITE=0x16035f0
LEA_FDE=(0x16035e0,0x160361a)
CHAIN_TABLE=0x63f3d50
CHAIN_METHOD_SLOT=0x63f3d68
CHAIN_METHOD=0x141e8f0
EXPECTED_RIP_REFS=[LEA_SITE]
LIMITS=('Pointer formatter 0x15eadd0 only: the two loads that dereference the '
 'pointer-to-pointer value argument (the flag-group pointer loaded from [rdi] at '
 '0x15eadd0 and the flag group\'s first byte loaded at 0x15eadd3 — the first '
 'dereference of the flag-group pointer itself in the chain), the unchecked '
 'indexing of the two .rodata tables (the qword length table at 0x457fc0 and the '
 'relative-pointer table at 0x46a838) whose four established entries select the '
 'byte strings Error/Warn/Info/Debug, the two descriptor words it reads (out at '
 '+0x0 and table at +0x8; the spec dword and field A/B are never read), the '
 'method word it loads from table +0x18, and the tail jump through that method '
 'with (out, selected pointer, selected length). Which byte value the flag '
 'group\'s first byte actually holds on the chain call — who writes that byte '
 'of the block the derived-byte callee\'s pair record points at — and what the '
 'table method at +0x18 computes are NOT established by these bytes: the '
 'descriptor construction is owned by the RE-015 flag-group-write-target '
 'packet, the pair-block construction by the RE-015 derived-byte-callee '
 'packet, and the method binding for the chain\'s consumer table (slot '
 '0x63f3d68 -> 0x141e8f0) is cited from the write-target packet, not '
 're-derived. Entries of either table past index 3 are NOT established: the '
 'body performs no bounds check, and the bytes that follow the length '
 'table\'s fourth entry are an unrelated string constant. No captured code '
 'executed, no runtime value, indirect-call recovery, #94 correspondence, or '
 'reconstruction gate is claimed.')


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
    _exact_int(CHAIN_METHOD, "chain method", 1 << 512, -(1 << 512))
    _exact_int(CHAIN_METHOD_SLOT, "chain method slot", 1 << 512, -(1 << 512))
    _exact_int(CHAIN_TABLE, "chain table", 1 << 512, -(1 << 512))
    _exact_list(EXPECTED_RIP_REFS, "expected rip refs")
    _exact_pinned(EXPECTED_RIP_REFS, "expected rip refs")
    _exact_int(FORMATTER, "formatter", 1 << 512, -(1 << 512))
    _exact_tuple(LEA_FDE, "lea fde")
    _exact_pinned(LEA_FDE, "lea fde")
    _exact_int(LEA_SITE, "lea site", 1 << 512, -(1 << 512))
    _exact_int(LENGTH_TABLE, "length table", 1 << 512, -(1 << 512))
    _exact_str(LIMITS, "limits")
    _exact_dict(OWNERS, "owners")
    _exact_pinned(OWNERS, "owners")
    _exact_path(PACKET, "packet")
    _exact_int(POINTER_TABLE, "pointer table", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_dict(SELECTIONS, "selections")
    _exact_pinned(SELECTIONS, "selections")
    _exact_str(SHA, "sha")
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
    fmt_hits=[]
    for a,i,v in struct.iter_unpack('<QQq',data[sec['offset']:sec['offset']+sec['size']]):
        by_offset.setdefault(a,[]).append((i,v))
        if v==FORMATTER:
            fmt_hits.append(a)
    return by_offset,fmt_hits


def chain_method_binding(data):
    _exact_image_data(data, "data")
    by_offset,_=relocations(data)
    if by_offset.get(CHAIN_METHOD_SLOT)!=[(8,CHAIN_METHOD)]:
        raise ValueError('chain method binding changed')
    return {'table':hex(CHAIN_TABLE),'slot':hex(CHAIN_METHOD_SLOT),
            'method':hex(CHAIN_METHOD)}


def address_as_data_count(data):
    _exact_image_data(data, "data")
    sec=next(s for s in sections(data) if s['name']=='.rela.dyn')
    needle=struct.pack('<Q',FORMATTER);count=0;index=data.find(needle)
    while index!=-1:
        if not (sec['offset']<=index<sec['offset']+sec['size']):
            count+=1
        index=data.find(needle,index+1)
    return count


def reference_census(data):
    _exact_image_data(data, "data")
    _,fmt_hits=relocations(data)
    text=next(s for s in sections(data) if s['name']=='.text')
    body=data[text['offset']:text['offset']+text['size']];base=text['address']
    direct=[]
    for op in (b'\xe8',b'\xe9'):
        index=body.find(op)
        while index!=-1:
            va=base+index
            if va+5+struct.unpack_from('<i',body,index+1)[0]==FORMATTER:
                direct.append(va)
            index=body.find(op,index+1)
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
               va+length+struct.unpack_from('<i',body,index+modrm_off+1)[0]==FORMATTER:
                refs.append(va)
            index=body.find(pat,index+1)
    return {'direct':sorted(direct),'relocation_references':sorted(fmt_hits),
            'rip_relative_refs':sorted(set(refs)),
            'address_as_data':address_as_data_count(data)}


def selection(flag_byte):
    """The established (pointer, length, bytes) the two tables assign to
    a flag byte. Only indices 0..3 are pinned: the body indexes both
    tables unchecked, and the bytes past the fourth length entry are an
    unrelated string constant, so no entry past index 3 is established."""
    _exact_int(flag_byte, "flag_byte", 1 << 512, -(1 << 512))
    _exact_tables()
    if flag_byte not in SELECTIONS:
        raise ValueError('table index not pinned')
    return SELECTIONS[flag_byte]


def simulate_formatter(flag_byte,descriptor,write_method):
    """One tail-called write, modelling the pinned bytes. descriptor is
    the 24-byte descriptor block: only its out word (+0x0) and table
    word (+0x8) are read; the spec dword and fields are never read, so
    they cannot affect the call. The method word loaded from
    table +0x18 is modelled by the write_method callable, invoked once
    as write_method(out, selected_pointer, selected_length); its
    result byte is the function's result (tail jump)."""
    _exact_int(flag_byte, "flag_byte", 1 << 512, -(1 << 512))
    if type(descriptor) not in (bytes, bytearray, memoryview):
        raise ValueError("descriptor must be an exact bytes-like buffer")
    _exact_callable(write_method, "write_method")
    out,table=struct.unpack_from('<QQ',descriptor,0)
    pointer,length,_=selection(flag_byte)
    return write_method(out,pointer,length)


def _pin(body,base,va,hexbytes,what):
    if type(body) not in (bytes, bytearray, memoryview):
        raise ValueError("body must be an exact bytes-like buffer")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(hexbytes, "hexbytes")
    _exact_str(what, "what")
    off=va-base;want=bytes.fromhex(hexbytes)
    if body[off:off+len(want)]!=want:
        raise ValueError(f'formatter {what} changed')


def _rip(body,base,va,insn_len,disp_at):
    if type(body) not in (bytes, bytearray, memoryview):
        raise ValueError("body must be an exact bytes-like buffer")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(insn_len, "insn_len", 1 << 512, -(1 << 512))
    _exact_int(disp_at, "disp_at", 1 << 512, -(1 << 512))
    return va+insn_len+struct.unpack_from('<i',body,disp_at-base)[0]


def formatter_trace(data):
    _exact_image_data(data, "data")
    start,end,_=OWNERS['pointer_formatter']
    _,body=read(data,start,end-start)
    def pin(va,hx,what): _pin(body,start,va,hx,what)
    def rip(va,ln,at): return _rip(body,start,va,ln,at)
    # The value argument is a pointer to the word holding the
    # flag-group pointer: load the pointer, then load its first byte.
    # This is the first dereference of the flag-group pointer itself
    # anywhere in the chain.
    pin(0x15eadd0,'488b07','value load')
    pin(0x15eadd3,'0fb600','first byte load')
    # Unchecked byte indexing of the length table into rdx.
    pin(0x15eadd6,'488d0d','length table lea')
    if rip(0x15eadd6,7,0x15eadd6+3)!=LENGTH_TABLE:
        raise ValueError('formatter length table lea target changed')
    pin(0x15eaddd,'488b14c1','length load')
    # Unchecked byte indexing of the relative-pointer table; the
    # selected pointer is table base + sign-extended dword entry.
    pin(0x15eade1,'488d0d','pointer table lea')
    if rip(0x15eade1,7,0x15eade1+3)!=POINTER_TABLE:
        raise ValueError('formatter pointer table lea target changed')
    pin(0x15eade8,'48630481','relative pointer load')
    pin(0x15eadec,'4801c8','pointer add')
    # Descriptor reads: out and table only; spec and fields are unread.
    pin(0x15eadef,'488b3e','out load')
    pin(0x15eadf2,'488b4e08','table load')
    pin(0x15eadf6,'488b4918','method load')
    pin(0x15eadfa,'4889c6','pointer argument move')
    pin(0x15eadfd,'ffe1','tail jump')
    selections=[]
    for index,(pointer,length,text) in sorted(SELECTIONS.items()):
        _,raw_len=read(data,LENGTH_TABLE+8*index,8)
        if struct.unpack('<Q',raw_len)[0]!=length:
            raise ValueError('selection changed')
        _,raw_rel=read(data,POINTER_TABLE+4*index,4)
        if POINTER_TABLE+struct.unpack('<i',raw_rel)[0]!=pointer:
            raise ValueError('selection changed')
        _,raw_text=read(data,pointer,length)
        if raw_text!=text:
            raise ValueError('selection changed')
        selections.append({'index':index,'pointer':hex(pointer),'length':length,
                           'bytes_hex':text.hex(),
                           'sha256':hashlib.sha256(text).hexdigest(),
                           'text':text.decode('ascii')})
    return {'arguments':{'value':'rdi','descriptor':'rsi'},
            'value_load':{'site':'0x15eadd0',
                          'loads':'the flag-group pointer from [rdi]'},
            'first_byte_load':{'site':'0x15eadd3','offset':0,
                               'reads':'the first byte of the flag group',
                               'first_dereference_in_chain':True},
            'length_table':{'base':hex(LENGTH_TABLE),'lea':'0x15eadd6',
                            'load':'0x15eaddd','index':'flag byte, unchecked'},
            'pointer_table':{'base':hex(POINTER_TABLE),'lea':'0x15eade1',
                             'load':'0x15eade8','add':'0x15eadec',
                             'index':'flag byte, unchecked',
                             'entry':'sign-extended dword, added to the table base'},
            'selections':selections,
            'descriptor_reads':{'out_load':'0x15eadef','table_load':'0x15eadf2',
                                'method_load':'0x15eadf6',
                                'spec_dword':None,'field_a':None,'field_b':None},
            'tail_call':{'site':'0x15eadfd','form':'jmp rcx (tail call)',
                         'target':'the method word at descriptor table +0x18',
                         'arguments':{'rdi':'descriptor out',
                                      'rsi':'selected string pointer',
                                      'rdx':'selected string length'},
                         'return':"the method's AL is the function's result"},
            'writes_to_out':'none directly; the tail-called table method performs the write',
            'builds_records':False,'dispatches_formatter':False}


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    binding=chain_method_binding(data)
    census=reference_census(data)
    if census['direct'] or census['relocation_references'] or \
       census['rip_relative_refs']!=EXPECTED_RIP_REFS or census['address_as_data']!=0:
        raise ValueError('reference census changed')
    _,fs,_=fde_extents(data);fdes={(f['start'],f['end']):f for f in fs}
    owners=[]
    for role,(a,b,sha) in OWNERS.items():
        if (a,b) not in fdes:
            raise ValueError('formatter scope FDE changed')
        offset,raw=read(data,a,b-a)
        if hashlib.sha256(raw).hexdigest()!=sha:
            raise ValueError(f'{role} body changed')
        records={}
        for kind in ['fde','cie']:
            va=fdes[(a,b)][kind];n=struct.unpack('<I',read(data,va,4)[1])[0]+4
            records[kind]={'va':hex(va),'bytes_hex':read(data,va,n)[1].hex()}
        owners.append({'role':role,'start':hex(a),'end':hex(b),'file_offset':hex(offset),'bytes':b-a,'sha256':sha,'frames':records})
    return {'target_sha256':SHA,'owners':owners,
            'formatter':formatter_trace(data),
            'chain_method_binding':binding,
            'reference_census':{'direct':0,'via_formatter_slot':0,
                                'relocation_references':[],
                                'rip_relative_refs':[hex(s) for s in census['rip_relative_refs']],
                                'lea_site':hex(LEA_SITE),
                                'lea_fde':[hex(LEA_FDE[0]),hex(LEA_FDE[1])],
                                'address_as_data':0},
            'chain_verdict':'The pointer formatter is where the flag-group '
                            'pointer is first dereferenced in the chain: it '
                            'loads the flag-group pointer from its value '
                            'argument and reads the flag group\'s first byte, '
                            'then uses that byte as an unchecked index into '
                            'two .rodata tables — a qword length table at '
                            '0x457fc0 and a relative-pointer table at '
                            '0x46a838 — whose four established entries select '
                            'the byte strings Error (5), Warn (4), Info (4) '
                            'and Debug (5). It reads only the descriptor\'s '
                            'out and table words, loads the method word at '
                            'table +0x18, and tail-jumps to it with (out, '
                            'selected pointer, selected length); the spec '
                            'dword and fields are never read. It builds no '
                            'record and dispatches no further formatter.',
            'captured_code_executed':False,'limits':LIMITS}


def generate(binary,output):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
    _exact_tables()
    data=binary.read_bytes()
    if len(data)!=105896032 or hashlib.sha256(data).hexdigest()!=SHA:
        raise ValueError('expected pinned node115')
    report=analyze(data);output.mkdir(parents=True,exist_ok=True);lines=[]
    with tempfile.TemporaryDirectory() as directory:
        snapshot=Path(directory)/'node115.elf';snapshot.write_bytes(data)
        native=subprocess.check_output(['readelf','-wf',str(snapshot)],text=True)
        for role,(a,b,_) in OWNERS.items():
            rows=[l for l in native.splitlines() if f'pc={a:016x}..{b:016x}' in l]
            if len(rows)!=1:
                raise ValueError('native formatter FDE disagreement')
            lines.extend(rows)
            asm=subprocess.check_output(['objdump','-d','-M','intel','--insn-width=16',f'--start-address={a:#x}',f'--stop-address={b:#x}',str(snapshot)],text=True)
            ins=decode_export(asm,a,b,read(data,a,b-a)[1])
            required=[0x15eadd0,0x15eadd3,0x15eadd6,0x15eaddd,0x15eade1,0x15eade8,
                      0x15eadec,0x15eadef,0x15eadf2,0x15eadf6,0x15eadfa,0x15eadfd]
            if not set(required)<=set(ins):
                raise ValueError('formatter evidence site not native instruction start')
            (output/'formatter.objdump.txt').write_bytes(asm.replace(str(snapshot),'<authenticated-node115>').encode('utf-8'))
    (output/'frames.txt').write_bytes(('\n'.join(lines)+'\n').encode('utf-8'))
    (output/'records.json').write_bytes((json.dumps(report,indent=2)+'\n').encode('utf-8'))
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=Path,default=TARGET)
    p.add_argument('--output',type=Path,default=ROOT/'work/pointer-formatter115')
    args=p.parse_args();report=generate(args.binary,args.output)
    print(json.dumps({'functions':len(report['owners']),'bytes':sum(x['bytes'] for x in report['owners']),'executed':False}))
