#!/usr/bin/env python3
"""Digest-bound numeric-selector projections, not an instruction interpreter."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from artifacts import ROOT
from elf_index import sections
from fde_extents import fde_extents
from foundation_millis import decode_export

TARGET=ROOT/'artifacts/node/115/hl-node'
PACKET=ROOT/'research/work-items/RE-001-node115-numeric-selector'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIZE=105896032
SPEC_SHA='09a6b1fe74fba181f75ced28188b6ecb3122b890dd707b727e60ef2151c61ce5'
U64=(1<<64)-1
FIELDS={
 'special_word':(0x46aa788,'Q'),'special_last':(0x46aa79a,'b'),
 'prefix_hash':(0x46aa7a9,'b'),'prefix_at':(0x46aa7ae,'b'),
 'zero_prefix':(0x46aa8e9,'B'),'numeric_tag':(0x46aa875,'H'),'string_tag':(0x46aa85a,'H'),
 'output_at_prefix':(0x46aab01,'B'),'format_small_threshold':(0x46aa903,'I'),'at_bound':(0x46aab07,'i'),'hash_sub_immediate':(0x46aab18,'i'),
 'hash_add_immediate':(0x46aab21,'i'),'hash_floor':(0x46aab35,'i'),
 'lookup_bound':(0x46aa586,'i'),'lookup_sub_immediate':(0x46aa5c6,'i'),
 'lookup_multiplier':(0x46aa5cc,'Q'),'lookup_shift':(0x46aa5dd,'B'),
 'lookup_second_remainder':(0x46aa5ee,'B'),'lookup_second_offset':(0x46aa5f6,'I'),
 'format_multiplier':(0x46aa90b,'Q'),'format_shift':(0x46aa929,'B'),
 'format_divisor':(0x46aa92c,'I'),'pair_multiplier':(0x46aa939,'I'),
 'pair_shift':(0x46aa93f,'B'),'tail_multiplier':(0x46aa982,'I'),
 'tail_shift':(0x46aa988,'B'),'tail_preshift':(0x46aa97c,'B'),
 'format_loop_limit':(0x46aa969,'I'),'short_digit_limit':(0x46aa8a1,'B'),
 'caller_tag_a':(0x2c6fa3c,'I'),'caller_tag_b':(0x2c6fdec,'I'),
 'caller_mask_a':(0x2c6fa58,'B'),'caller_mask_b':(0x2c6fe08,'B'),
 'caller_store_tag_a':(0x2c6fa6e,'H'),'caller_store_tag_b':(0x2c6fe1e,'H'),
 'caller_discriminator_a':(0x2c6fa63,'i'),'caller_discriminator_b':(0x2c6fe13,'i'),
 'caller_payload_offset_a':(0x2c6fa6a,'B'),'caller_payload_offset_b':(0x2c6fe1a,'B')}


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
    _exact_dict(FIELDS, "fields")
    _exact_pinned(FIELDS, "fields")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(SIZE, "size", 1 << 512, -(1 << 512))
    _exact_str(SPEC_SHA, "spec sha")
    _exact_path(TARGET, "target")
    _exact_int(U64, "u64", 1 << 512, -(1 << 512))

def require(ok,message):
    _exact_bool(ok, "ok")
    _exact_str(message, "message")
    if not ok:raise ValueError(message)


def specification():
    raw=(PACKET/'spec.json').read_bytes();require(hashlib.sha256(raw).hexdigest()==SPEC_SHA,'numeric selector specification changed')
    return json.loads(raw)


def reader(data):
    _exact_image_data(data, "data")
    ss=sections(data)
    def read(a,n):
        ms=[s for s in ss if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size']]
        require(len(ms)==1,'expected one complete file-backed mapping')
        s=ms[0];o=s['offset']+a-s['address'];return bytes(data[o:o+n])
    return ss,read


def parameters(data):
    _exact_image_data(data, "data")
    _,read=reader(data)
    return {name:struct.unpack('<'+fmt,read(a,struct.calcsize('<'+fmt)))[0] for name,(a,fmt) in FIELDS.items()}


def render_integer(value,p,table):
    """Four-digit integer grouping equations; no instruction state or PC."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_dict(p, "p")
    _exact_image_data(table, "table")
    require(type(value)is int and 0<=value<=U64,'outside u64 rendering')
    original=value;parts=[]
    def pair(n):
        require(0<=n<100,'pair lookup outside proved domain')
        return table[2*n:2*n+2]
    if value>=p['format_small_threshold']:
        for _ in range(6):
            q=(value*p['format_multiplier'])>>(64+p['format_shift'])
            r=(value-p['format_divisor']*q)&0xffffffff
            high=((r*p['pair_multiplier'])&0xffffffff)>>p['pair_shift']
            low=(r-100*high)&0xffffffff
            parts.insert(0,pair(high)+pair(low))
            previous=value;value=q
            if previous<=p['format_loop_limit']:break
        else:raise ValueError('outside proved finite grouping domain')
    if value>9:
        q=(((((value>>p['tail_preshift'])&0xffff)*p['tail_multiplier'])&0xffffffff)>>p['tail_shift'])
        r=(value-100*q)&0xffffffff;parts.insert(0,pair(r));value=q
    if original==0 or value!=0:parts.insert(0,pair(value&15)[1:])
    return b''.join(parts)


def numeric_projection(value,p,table):
    """Conditional numeric-state equation; other states are not called errors."""
    _exact_bytes(value, "value")
    _exact_dict(p, "p")
    _exact_image_data(table, "table")
    _exact_tables()
    require(isinstance(value,bytes),'byte-slice model requires bytes')
    fallback={'tag':p['string_tag'],'copied_bytes_hex':value.hex()}
    last=p['special_last'];special=p['special_word'].to_bytes(8,'little')+bytes([last]) if 0<=last<256 else None
    if value==special:return {'tag':p['numeric_tag'],'value':0}
    if len(value)<2 or value[0] not in (p['prefix_hash'],p['prefix_at']):return fallback
    digits=value[1:]
    # More than20 digits cannot equal a canonical u64 rendering, regardless of
    # how many leading zeros a successful checked accumulation consumes.
    if len(digits)>20 or not re.fullmatch(rb'(?:0|[1-9][0-9]*)',digits):return fallback
    n=int(digits)
    if n>U64:return fallback
    if value[0]==p['zero_prefix'] and n==0:return fallback
    rendered=render_integer(n,p,table)
    if rendered!=digits:return fallback
    if value[0]==p['output_at_prefix']:
        if n>=p['at_bound']:return fallback
        return {'tag':p['numeric_tag'],'value':n}
    offset=-p['hash_sub_immediate']
    require(offset==p['hash_add_immediate'] and offset>=p['hash_floor']>=0,'unsupported inconsistent projection constants')
    return {'tag':p['numeric_tag'],'value':min(U64,n+offset)}


def early_caller_gate(tag,al,p,which):
    """Only the selected early store branch, not the whole caller result."""
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    _exact_int(al, "al", 1 << 512, -(1 << 512))
    _exact_dict(p, "p")
    _exact_str(which, "which")
    require(which in ('a','b') and 0<=tag<65536 and 0<=al<256,'outside selected gate domain')
    return tag==p['caller_tag_'+which] and bool(al&p['caller_mask_'+which])


def lookup_projection(value,p):
    """Raw namespace cutpoints; context-dependent paths are left unresolved."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_dict(p, "p")
    require(type(value)is int and 0<=value<=U64,'outside u64 namespace')
    if value<p['lookup_bound']:return {'path':'context-dependent-direct','index':value}
    n=(value+p['lookup_sub_immediate'])&U64
    q=((n*p['lookup_multiplier'])>>64)>>(p['lookup_shift']&63)
    r=(n-10*q)&U64
    if r==0:return {'path':'context-dependent-table','quotient':q,'remainder':r,'selector_offset':0}
    if r==p['lookup_second_remainder']:return {'path':'context-dependent-table','quotient':q,'remainder':r,'selector_offset':p['lookup_second_offset']}
    return {'path':'fast-zero','quotient':q,'remainder':r,'rax':0,'rdx':r}


def division_certificates(p):
    """Integer inequalities proving the observed reciprocal divisions."""
    _exact_dict(p, "p")
    rows=[]
    for name,m,d,s,maximum in [('lookup',p['lookup_multiplier'],10,64+p['lookup_shift'],U64),
       ('format',p['format_multiplier'],p['format_divisor'],64+p['format_shift'],U64),
       ('pair',p['pair_multiplier'],100,p['pair_shift'],9999),
       ('tail',p['tail_multiplier'],25,p['tail_shift'],249)]:
        e=m*d-(1<<s)
        require(0<=e and maximum*e<(1<<s),'reciprocal division certificate changed: '+name)
        rows.append({'name':name,'multiplier':m,'divisor':d,'shift':s,'maximum':maximum,'excess':e,'bound':maximum*e,'power':1<<s})
    require(p['tail_preshift']==2 and p['short_digit_limit']==17 and p['format_loop_limit']==9999999 and p['format_small_threshold']==1000,'format/accumulation domain changed')
    return rows


def caller_branches(data):
    _exact_image_data(data, "data")
    _,read=reader(data);result={}
    for site in [0x2c6fa59,0x2c6fe09]:
        raw=read(site,6);require(raw[:2]==b'\x0f\x84','caller zero-branch opcode changed')
        result[str(site)]=site+6+int.from_bytes(raw[2:],'little',signed=True)
    return result


def extract(data):
    _exact_image_data(data, "data")
    spec=specification();ss,read=reader(data);_,fs,_=fde_extents(data)
    sec=next(s for s in ss if s['name']=='.rela.dyn')
    rels={a:(i,v) for a,i,v in struct.iter_unpack('<QQq',data[sec['offset']:sec['offset']+sec['size']])}
    dyn=next(s for s in ss if s['name']=='.dynsym');strings_sec=next(s for s in ss if s['name']=='.dynstr');strings=data[strings_sec['offset']:strings_sec['offset']+strings_sec['size']]
    facts=[];bindings={};exports={};native_frames=[]
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/'node115.elf';path.write_bytes(data)
        frames=subprocess.check_output(['readelf','-wf',str(path)],text=True)
        for owner in spec['functions']:
            a,b=owner['start'],owner['end'];found=[f for f in fs if (f['start'],f['end'])==(a,b)];require(len(found)==1,'numeric owner FDE changed');f=found[0]
            require(sum(s['type']==1 and bool(s['flags']&4) and s['address']<=a and b<=s['address']+s['size'] for s in ss)==1,'owner outside unique executable section')
            body=read(a,b-a);asm=subprocess.check_output(['objdump','-d','-M','intel','--insn-width=16',f'--start-address={a:#x}',f'--stop-address={b:#x}',str(path)],text=True)
            decode_export(asm,a,b,body);calls={};rip={};rows=[]
            for line in asm.splitlines():
                m=re.match(r'^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}\s+)+)(\S+)\s*(.*)$',line)
                if not m:continue
                va=int(m[1],16);raw=bytes.fromhex(m[2]);rows.append((va,raw))
                if raw[:1]==b'\xe8':calls[str(va)]=va+len(raw)+int.from_bytes(raw[1:],'little',signed=True)
                q=re.search(r'#\s*([0-9a-f]+)',m[4])
                if q:
                    target=int(q[1],16);rip[str(va)]=target
                    if target in rels:
                        info,value=rels[target];index=info>>32;name=None
                        if index:
                            o=struct.unpack_from('<I',data,dyn['offset']+24*index)[0];name=strings[o:strings.index(0,o)].decode()
                        bindings[str(target)]={'kind':info&0xffffffff,'symbol_index':index,'addend':value,'symbol':name}
            matched=[l for l in frames.splitlines() if f'pc={a:016x}..{b:016x}' in l];require(len(matched)==1,'native FDE disagreement')
            meta={k:f[k] for k in ['start','end','fde','cie']};meta.update(body_sha256=hashlib.sha256(body).hexdigest(),instructions=len(rows),direct_calls=calls,rip_bindings=rip)
            for kind in ['fde','cie']:
                va=f[kind];n=int.from_bytes(read(va,4),'little')+4;meta[kind+'_bytes_hex']=read(va,n).hex()
            native_frames.append(matched[0])
            facts.append(meta);exports[f'{a:x}.objdump.txt']=asm.replace(str(path),'<authenticated-node115>')
    exports['frames.txt']='\n'.join(native_frames)+'\n'
    return {'target_sha256':SHA,'functions':facts,'relocations':bindings,'decimal_pair_table':{'address':0x46ea12,'bytes_hex':read(0x46ea12,200).hex()}},exports


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    spec=specification();p=parameters(data);require(p==spec['parameters'],'numeric projection parameters changed')
    branches=caller_branches(data);require(branches==spec['caller_zero_branches'],'caller zero-branch destination changed')
    certificates=division_certificates(p);actual,exports=extract(data)
    for key in ['functions','relocations','decimal_pair_table']:require(actual[key]==spec[key],'numeric '+key+' bindings changed')
    table=bytes.fromhex(actual['decimal_pair_table']['bytes_hex']);require(table==''.join(f'{i:02d}' for i in range(100)).encode(),'decimal pair table changed')
    examples=[]
    for value in [b'PURR/USDC',b'@0',b'@1',b'@99999999',b'@100000000',b'#0',b'#1',b'#2',b'#10',b'#01',b'#+1',b'#18446744073709551615',b'#18446744073709551616']:
        state=numeric_projection(value,p,table);row={'input_hex':value.hex(),'numeric_projection':state}
        if state['tag']==p['numeric_tag']:row['lookup_projection']=lookup_projection(state['value'],p)
        examples.append(row)
    actual.update(parameters=p,caller_zero_branches=branches,division_certificates=certificates,examples=examples,captured_instructions_executed=False,
       limits='Conditional numeric-state/namespace projections, not a complete parser/runtime/type/ABI or lookup result. memcpy/bcmp obey their imported contracts; allocation returns valid disjoint memory or does not return normally. Opaque lookup/formatting/error helpers, context data and original types remain unclosed. No component gate or captured execution.')
    return actual,exports


def generate(binary,output):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
    _exact_tables()
    data=binary.read_bytes();require(len(data)==SIZE and hashlib.sha256(data).hexdigest()==SHA,'expected pinned node115')
    report,exports=analyze(data);output.mkdir(parents=True,exist_ok=True)
    for name,text in exports.items():(output/name).write_bytes(text.encode())
    (output/'records.json').write_bytes((json.dumps(report,indent=2)+'\n').encode())
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=ROOT/'work/numeric-selector')
    a=p.parse_args();r=generate(TARGET,a.output);print(json.dumps({'bytes':sum(f['end']-f['start'] for f in r['functions']),'instructions':sum(f['instructions'] for f in r['functions']),'captured_execution':False}))
