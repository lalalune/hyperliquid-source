#!/usr/bin/env python3
"""RE-001: node115 latency-associated two observers and uncapped record, static only."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import struct
import subprocess
import tempfile
from artifacts import ROOT
from elf_index import sections
from fde_extents import fde_extents
from foundation_millis import decode_export

TARGET=ROOT/'artifacts/node/115/hl-node'
PACKET=ROOT/'research/work-items/RE-001-node115-latency-projection'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x51c9a70,0x51c9cad
BODY_SHA='a426a545391855818dae5d702ed7e0001862df9cd4e40da48f4591fe53607e58'
BINDINGS={0x64a3618:0x44bf3e,0x64a3630:0x44bf3e,0x64e0990:0x1629690,
          0x64e0fc0:0x162a290,0x64e1010:0x1547530}
DIRECT={0x51c9c63:0x4e3d2c0,0x51c9c7d:0x14c3950,0x51c9c85:0x1533e80,0x51c9c99:0x14c4d00}
RIP={0x51c9a99:(b'\xff\x15',0x64e0990),0x51c9b20:(b'\xff\x15',0x64e0fc0),
     0x51c9b84:(b'\xff\x15',0x64e1010),0x51c9b95:(b'\xff\x15',0x64e0fc0),
     0x51c9c12:(b'\xff\x15',0x64e1010),
     0x51c9b53:(b'\xf2\x0f\x5e\x0d',0x458d50),0x51c9bcb:(b'\xf2\x0f\x5e\x05',0x458d50),
     0x51c9b67:(b'\x66\x0f\x2e\x0d',0x459010),0x51c9bdf:(b'\x66\x0f\x2e\x05',0x459010),
     0x51c9bfa:(b'\xf2\x0f\x10\x05',0x459718),
     0x51c9b75:(b'\x48\x8d\x15',0x64a3618),0x51c9c06:(b'\x48\x8d\x15',0x64a3630)}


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
    _exact_dict(DIRECT, "direct")
    _exact_pinned(DIRECT, "direct")
    _exact_int(END, "end", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_dict(RIP, "rip")
    _exact_pinned(RIP, "rip")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(START, "start", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")

def read(data,va,n):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    matches=[s for s in sections(data) if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size']]
    if len(matches)!=1:raise ValueError('expected unique file-backed mapping')
    s=matches[0];off=s['offset']+va-s['address'];return off,bytes(data[off:off+n])


def parameters(data):
    _exact_image_data(data, "data")
    return {'divisor':struct.unpack('<d',read(data,0x458d50,8)[1])[0],
            'positive_infinity_hex':read(data,0x459010,8)[1].hex(),
            'cap':struct.unpack('<d',read(data,0x459718,8)[1])[0],
            'first_correction':struct.unpack('<i',read(data,0x51c9b3e,4)[1])[0],
            'second_correction':struct.unpack('<i',read(data,0x51c9bb3,4)[1])[0],
            'saved_value_stack_offset':read(data,0x51c9bf2,1)[1][0],
            'reload_stack_offset':read(data,0x51c9c54,1)[1][0],
            'record_stack_offset':read(data,0x51c9c5a,1)[1][0],
            'record_base_stack_offset':read(data,0x51c9c5f,1)[1][0]}


def corrected_pair(s,n,correction=-1000000000):
    _exact_int(s, "s", 1 << 512, -(1 << 512))
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    _exact_int(correction, "correction", 1 << 512, -(1 << 512))
    if not -(1<<63)<=s<(1<<63) or not -(1<<31)<=n<(1<<31):
        raise ValueError('outside raw signed return-pair domain')
    return (s+1,n+correction) if s<0 and n>0 else (s,n)


def numeric_projection(p,s,n):
    """Finite raw-pair algebra under ordinary binary64 rounding, not a clock model."""
    _exact_dict(p, "p")
    _exact_int(s, "s", 1 << 512, -(1 << 512))
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    _exact_tables()
    s,n=corrected_pair(s,n,p['second_correction'])
    value=max(0.0,float(s)+float(n)/p['divisor'])
    if not math.isfinite(value):raise ValueError('outside finite projection')
    return {'observer_value':min(p['cap'],value),'record_value':value}


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    p=parameters(data)
    if p!={'divisor':1e9,'positive_infinity_hex':'000000000000f07f','cap':60.0,
           'first_correction':-1000000000,'second_correction':-1000000000,
           'saved_value_stack_offset':72,'reload_stack_offset':72,'record_stack_offset':40,'record_base_stack_offset':16}:
        raise ValueError('latency projection parameters changed')
    for site,(prefix,target) in RIP.items():
        code=read(data,site,len(prefix)+4)[1]
        if code[:len(prefix)]!=prefix or site+len(code)+struct.unpack_from('<i',code,len(prefix))[0]!=target:
            raise ValueError('latency RIP binding changed')
    for site,target in DIRECT.items():
        code=read(data,site,5)[1]
        if code[0]!=0xe8 or site+5+struct.unpack_from('<i',code,1)[0]!=target:raise ValueError('latency direct call changed')
    for site,target in [(0x51c9aa6,0x51c9c9e),(0x51c9ac9,0x51c9b8a)]:
        code=read(data,site,6)[1]
        if code[:2]!=b'\x0f\x84' or site+6+struct.unpack_from('<i',code,2)[0]!=target:raise ValueError('latency guard transfer changed')
    sec=next(s for s in sections(data) if s['name']=='.rela.dyn')
    rels={a:(i,v) for a,i,v in struct.iter_unpack('<QQq',data[sec['offset']:sec['offset']+sec['size']])}
    if any(rels.get(a)!=(8,v) for a,v in BINDINGS.items()):raise ValueError('latency relocation changed')
    path=b'node/src/abci_latency_sampler.rs'
    if read(data,0x44bf3e,len(path))[1]!=path:raise ValueError('latency source path changed')
    for slot,line,col in [(0x64a3618,70,38),(0x64a3630,73,48)]:
        if read(data,slot+8,16)[1]!=struct.pack('<QII',len(path),line,col):raise ValueError('latency source Location changed')
    _,fs,_=fde_extents(data);matches=[f for f in fs if (f['start'],f['end'])==(START,END)]
    if len(matches)!=1:raise ValueError('latency FDE changed')
    off,body=read(data,START,END-START)
    if hashlib.sha256(body).hexdigest()!=BODY_SHA:raise ValueError('latency instruction/dataflow changed')
    rawframes={}
    for kind in ['fde','cie']:
        va=matches[0][kind];n=struct.unpack('<I',read(data,va,4)[1])[0]+4
        rawframes[kind]={'va':hex(va),'bytes_hex':read(data,va,n)[1].hex()}
    return {'target_sha256':SHA,'start':hex(START),'end':hex(END),'bytes':END-START,'instructions':143,
            'file_offset':hex(off),'body_sha256':BODY_SHA,'frames':rawframes,'parameters':p,
            'relocations':{hex(a):hex(v) for a,v in BINDINGS.items()},
            'rip_bindings':{hex(a):hex(v) for a,(_,v) in RIP.items()},
            'direct_calls':{hex(a):hex(v) for a,v in DIRECT.items()},
            'observations':['initial tuple-provider call precedes inactive-anchor guard',
                            'optional first observer at object+0x260 receives zero for earlier anchor, else nonnegative projected pair; no local cap',
                            'normal second observer at object+0x4c0 receives min(60,nonnegative projected pair)',
                            'same second value is saved before MINSD, reloaded, and stored at record-relative+0x18 for opaque helper at object+0x720'],
            'captured_code_executed':False,
            'limits':'Source-associated local argument/dataflow only. Raw return-pair ABI, timebase, clock source, complete helper/observer/record effects, caller reachability, Rust reconstruction, runtime equivalence and all component gates remain unproved.'}


def generate(binary,output):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
    _exact_tables()
    data=binary.read_bytes()
    if len(data)!=105896032 or hashlib.sha256(data).hexdigest()!=SHA:raise ValueError('expected pinned node115')
    report=analyze(data);output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        snapshot=Path(directory)/'node115.elf';snapshot.write_bytes(data)
        frames=subprocess.check_output(['readelf','-wf',str(snapshot)],text=True)
        rows=[l for l in frames.splitlines() if f'pc={START:016x}..{END:016x}' in l]
        if len(rows)!=1:raise ValueError('native latency FDE disagreement')
        asm=subprocess.check_output(['objdump','-d','-M','intel','--insn-width=16',f'--start-address={START:#x}',f'--stop-address={END:#x}',str(snapshot)],text=True)
        ins=decode_export(asm,START,END,read(data,START,END-START)[1])
        if len(ins)!=143 or not set(RIP)|set(DIRECT)<=set(ins):raise ValueError('native latency instruction disagreement')
        raw=subprocess.check_output(['readelf','-rW',str(snapshot)],text=True)
        rels=[l for l in raw.splitlines() if any(l.startswith(f'{a:016x} ') for a in BINDINGS)]
        if len(rels)!=len(BINDINGS):raise ValueError('native latency relocations disagreement')
        for name,value in [('entry.objdump.txt',asm.replace(str(snapshot),'<authenticated-node115>')),('frames.txt','\n'.join(rows)+'\n'),('selected-relocations.txt','\n'.join(rels)+'\n')]:
            (output/name).write_bytes(value.encode('utf-8'))
    (output/'records.json').write_bytes((json.dumps(report,indent=2)+'\n').encode('utf-8'))
    return report


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--binary',type=Path,default=TARGET)
    ap.add_argument('--output',type=Path,default=ROOT/'work/latency-projection115');args=ap.parse_args()
    r=generate(args.binary,args.output);print(json.dumps({'functions':1,'bytes':r['bytes'],'executed':False}))
