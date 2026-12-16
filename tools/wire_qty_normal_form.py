#!/usr/bin/env python3
"""RE-001: static certificates for node115 WireQty-associated scalar preparation."""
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
PACKET=ROOT/'research/work-items/RE-001-node115-wire-qty-normal-form'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x41c57f0,0x41c5b83
BODY_SHA='697cfe8a1ab3360ab1777aff851cd9f4f65ba39e47eb842845d075831ac84483'
U32=(1<<32)-1
U64=(1<<64)-1
HMAX=(1<<31)-1
# Actual multiplier instruction, immediate offset, shift instruction, divisor,
# and preshift. Each site is independently confirmed as a native instruction.
HIGH=[(0x41c582c,2,0x41c5836,10,0),(0x41c58d0,3,0x41c58d7,100,0),
      (0x41c5913,3,0x41c591a,1000,0),(0x41c595f,2,0x41c5969,10000,0),
      (0x41c59a9,3,0x41c59b0,100000,5),(0x41c59f8,3,0x41c59ff,1000000,0),
      (0x41c5a3b,3,0x41c5a42,10000000,0),(0x41c5a87,3,0x41c5a8e,100000000,0)]
REM=[(0x41c588f,0x41c5896),(0x41c58db,0x41c58e2),(0x41c591e,0x41c5925),(0x41c596d,0x41c5974)]
SMALL=[(0x41c59b4,0x41c59bb,0x41c59be,21474,0xfe),
       (0x41c5a03,0x41c5a0a,0x41c5a0d,2147,0xfe),
       (0x41c5a46,0x41c5a4d,0x41c5a50,214,0x3e)]
FLAGS=[0x41c5882,0x41c58c0,0x41c5909,0x41c594f,0x41c599b,0x41c59e8,0x41c5a34,0x41c5a7a]
TEST_BRANCHES=[0x41c587d,0x41c58be,0x41c5907,0x41c594d,0x41c5999,0x41c59e6,0x41c5a32,0x41c5a78]
BINDINGS={0x64e95c8:0x5c449c0,0x64df6a0:0x1680c30,0x64df4a0:0x635de30,0x6482050:0x43e2bd}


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
    _exact_dict(BINDINGS, "bindings")
    _exact_pinned(BINDINGS, "bindings")
    _exact_str(BODY_SHA, "body sha")
    _exact_int(END, "end", 1 << 512, -(1 << 512))
    _exact_list(FLAGS, "flags")
    _exact_pinned(FLAGS, "flags")
    _exact_list(HIGH, "high")
    _exact_pinned(HIGH, "high")
    _exact_int(HMAX, "hmax", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_list(REM, "rem")
    _exact_pinned(REM, "rem")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_list(SMALL, "small")
    _exact_pinned(SMALL, "small")
    _exact_int(START, "start", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_list(TEST_BRANCHES, "test branches")
    _exact_pinned(TEST_BRANCHES, "test branches")
    _exact_int(U32, "u32", 1 << 512, -(1 << 512))
    _exact_int(U64, "u64", 1 << 512, -(1 << 512))

def read(data,va,n):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    rows=[s for s in sections(data) if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size']]
    if len(rows)!=1:
        raise ValueError('expected one file-backed mapping')
    s=rows[0];off=s['offset']+va-s['address']
    return off,bytes(data[off:off+n])


def reciprocal(c,shift,d,maximum):
    """Two-endpoint proof for all n in [0,N], not a sampled input test."""
    _exact_int(c, "c", 1 << 512, -(1 << 512))
    _exact_int(shift, "shift", 1 << 512, -(1 << 512))
    _exact_int(d, "d", 1 << 512, -(1 << 512))
    _exact_int(maximum, "maximum", 1 << 512, -(1 << 512))
    scale=1<<shift;error=c*d-scale
    if c<=0 or error<0:
        raise ValueError('reciprocal rounds downward')
    q,r=divmod(maximum,d)
    bounds=[q*error+r*c]
    if q:
        bounds.append((q-1)*error+(d-1)*c)
    worst=max(bounds)
    if worst>=scale:
        raise ValueError('reciprocal fails declared domain')
    return {'multiplier':hex(c),'shift':shift,'divisor':d,'maximum_input':maximum,
            'error':error,'extreme_fractional_numerators':bounds,'scale':scale,
            'complete_integer_domain':True}


def parameters(data):
    _exact_image_data(data, "data")
    high=[]
    for site,offset,shift_site,d,pre in HIGH:
        c=struct.unpack('<I',read(data,site+offset,4)[1])[0]
        shift=read(data,shift_site+3,1)[1][0]
        if pre and read(data,0x41c59a8,1)[1]!=bytes([pre]):
            raise ValueError('high-limb preshift changed')
        high.append({'multiplier':c,'shift':shift,'divisor':d,'preshift':pre})
    return {'high':high,'low_multiplier':struct.unpack('<Q',read(data,0x41c5851,8)[1])[0],
            'inverse_five':struct.unpack('<Q',read(data,0x41c5861,8)[1])[0],
            'divisibility_bound':struct.unpack('<Q',read(data,0x41c5872,8)[1])[0]}


def divisible_ten(x,inverse,bound):
    """Closed modular predicate extracted from IMUL/ROR/CMP, no CPU interpreter."""
    _exact_int(x, "x", 1 << 512, -(1 << 512))
    _exact_int(inverse, "inverse", 1 << 512, -(1 << 512))
    _exact_int(bound, "bound", 1 << 512, -(1 << 512))
    product=(x*inverse)&U64
    rotated=(product>>1)|((product&1)<<63)
    return rotated<=bound


def normal_form(n):
    """Independent mathematical normal form; not a recovered target implementation."""
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    if not 0<=n<(1<<63):
        raise ValueError('normal-form domain is the unsigned low63 bits')
    if n==0:
        return 0,0
    coefficient,scale=n,8
    while scale and coefficient%10==0:
        coefficient//=10;scale-=1
    return coefficient,scale


def limb_relation(n,params):
    """Algebraic split-limb recurrence used only to check the preparation theorem."""
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    _exact_dict(params, "params")
    if not 0<=n<(1<<63):
        raise ValueError('limb-relation domain is the unsigned low63 bits')
    if n==0:
        return 0,0
    high0=n>>32;low=n&U32
    highs=[high0]+[((high0>>r['preshift'])*r['multiplier'])>>r['shift'] for r in params['high']]
    for k in range(8):
        mixed=(highs[k]%10)*(1<<32)+low
        if not divisible_ten(mixed,params['inverse_five'],params['divisibility_bound']):
            return (highs[k]<<32)|low,8-k
        low=(mixed*params['low_multiplier'])>>64
    return (highs[8]<<32)|low,0


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    _,fs,_=fde_extents(data);f=next((f for f in fs if (f['start'],f['end'])==(START,END)),None)
    if f is None:
        raise ValueError('WireQty preparation FDE changed')
    p=parameters(data);proofs=[]
    for row in p['high']:
        d=row['divisor']>>row['preshift'];n=HMAX>>row['preshift']
        if row['multiplier']*n>U64:
            raise ValueError('high-limb product no longer fits u64')
        proofs.append(reciprocal(row['multiplier'],row['shift'],d,n))
    proofs.append(reciprocal(p['low_multiplier'],64,10,10*(1<<32)-1))
    if (p['inverse_five']*5)&U64!=1 or p['divisibility_bound']!=U64//10:
        raise ValueError('modular divisibility certificate changed')
    for site,shift_site in REM:
        c=struct.unpack('<I',read(data,site+3,4)[1])[0];shift=read(data,shift_site+3,1)[1][0]
        proofs.append(reciprocal(c,shift,10,HMAX//10))
    for site,shift_site,mask_site,n,mask in SMALL:
        c=struct.unpack('<I',read(data,site+3,4)[1])[0];shift=read(data,shift_site+2,1)[1][0]
        proofs.append(reciprocal(c,shift,5,n))
        if read(data,mask_site+2,1)[1]!=bytes([mask]) or n*c>U32:
            raise ValueError('small-limb mask/product certificate changed')
        # Exhaustive bounded high-word subdomains, at most 21475 values.
        for h in range(n+1):
            q=(h*c)>>shift
            twice=q&(~1 if mask==0xfe else 0x3e)
            if twice*5!=10*(h//10) or not 0<=h-twice*5<10:
                raise ValueError('small-limb remainder certificate failed')
    for k,site in enumerate(FLAGS):
        code=read(data,site,5)[1]
        if code[0]!=0xbf or struct.unpack_from('<I',code,1)[0]!=(8-k)<<16:
            raise ValueError('scale-selection immediate changed')
    for site in TEST_BRANCHES:
        if read(data,site,1)[1]!=b'\x76':
            raise ValueError('divisibility JBE polarity changed')
    sec=next(s for s in sections(data) if s['name']=='.rela.dyn')
    rels={a:(i,v) for a,i,v in struct.iter_unpack('<QQq',data[sec['offset']:sec['offset']+sec['size']])}
    if any(rels.get(a)!=(8,v) for a,v in BINDINGS.items()):
        raise ValueError('WireQty code/source relocation changed')
    path=b'l1/src/wire_qty.rs'
    if read(data,0x43e2bd,len(path))[1]!=path or read(data,0x6482058,16)[1]!=struct.pack('<QII',len(path),29,48):
        raise ValueError('WireQty source Location changed')
    for a,text in [(0x7c66fd,b'called `Result::unwrap()` on an `Err` value'),(0x7c66c0,b'a Display implementation returned an error unexpectedly')]:
        if read(data,a,len(text))[1]!=text:
            raise ValueError('WireQty diagnostic changed')
    proofs=list({json.dumps(row,sort_keys=True):row for row in proofs}.values())
    off,body=read(data,START,END-START)
    if hashlib.sha256(body).hexdigest()!=BODY_SHA:
        raise ValueError('WireQty preparation instruction dataflow changed')
    rawframes={}
    for kind in ['fde','cie']:
        va=f[kind];n=struct.unpack('<I',read(data,va,4)[1])[0]+4
        rawframes[kind]={'va':hex(va),'bytes_hex':read(data,va,n)[1].hex()}
    return {'target_sha256':SHA,'start':hex(START),'end':hex(END),'bytes':END-START,'instructions':237,
            'file_offset':hex(off),'body_sha256':BODY_SHA,'frames':rawframes,
            'parameters':p,'reciprocal_certificates':proofs,
            'modular_divisibility_proof':'Odd x rotates a set bit into bit63, exceeding bound. Even x=2z gives y=(z*inv5) mod2^63; y<=floor((2^63-1)/5) iff z=5y, since 5y cannot wrap. Therefore predicate iff x is divisible by10.',
            'preparation_theorem':'For raw RSI N in[0,2^63-1], coefficient/scale abstract tuple removes at most8 trailing decimal zeros, with N=coefficient*10^(8-scale); zero maps to(0,0).',
            'prepared_words':'RSP+0x20=(scale<<16); +0x24=0; +0x28=coefficient low32; +0x2c=coefficient high32',
            'relative_bindings':{hex(a):hex(v) for a,v in BINDINGS.items()},
            'captured_code_executed':False,
            'limits':'Static scalar preparation before opaque formatter only. Original Rust input/niche representation, Decimal ABI, wire quantity units, rendered string, caller reachability, formatter/error/unwind closure and reconstruction gates are unproved. Sign-bit-set path reaches an unwrap diagnostic, not a proven negative-quantity policy.'}


def generate(binary,output):
    _exact_path(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    data=binary.read_bytes()
    if len(data)!=105896032 or hashlib.sha256(data).hexdigest()!=SHA:
        raise ValueError('expected pinned node115')
    report=analyze(data);output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        snapshot=Path(directory)/'node115.elf';snapshot.write_bytes(data)
        frames=subprocess.check_output(['readelf','-wf',str(snapshot)],text=True)
        rows=[l for l in frames.splitlines() if f'pc={START:016x}..{END:016x}' in l]
        if len(rows)!=1:
            raise ValueError('native WireQty FDE disagreement')
        asm=subprocess.check_output(['objdump','-d','-M','intel','--insn-width=16',f'--start-address={START:#x}',f'--stop-address={END:#x}',str(snapshot)],text=True)
        ins=decode_export(asm,START,END,read(data,START,END-START)[1])
        required={a for a,_,s,_,_ in HIGH}|{s for a,_,s,_,_ in HIGH}|set(FLAGS)|set(TEST_BRANCHES)|{0x41c584f,0x41c585f,0x41c5870,0x41c5a92,0x41c5a96,0x41c5a9e,0x41c5aa2,0x41c5aeb,0x41c5b4a}
        if len(ins)!=237 or not required<=set(ins):
            raise ValueError('native WireQty instruction count/boundary disagreement')
        (output/'body.objdump.txt').write_bytes(asm.replace(str(snapshot),'<authenticated-node115>').encode('utf-8'))
        (output/'frames.txt').write_bytes(('\n'.join(rows)+'\n').encode('utf-8'))
    (output/'records.json').write_bytes((json.dumps(report,indent=2)+'\n').encode('utf-8'))
    return report


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--binary',type=Path,default=TARGET)
    ap.add_argument('--output',type=Path,default=ROOT/'work/wire-qty-normal-form115')
    args=ap.parse_args();r=generate(args.binary,args.output)
    print(json.dumps({'bytes':r['bytes'],'instructions':237,'captured_code_executed':False}))
