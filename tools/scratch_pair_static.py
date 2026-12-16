#!/usr/bin/env python3
"""RE-015: digest-bound node115 scratch-name value pair of config accessor 0x1568d80."""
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
PACKET=ROOT/'research/work-items/RE-015-node115-scratch-name-pair'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OWNERS={
 'accessor':(0x1568d80,0x1568dd6,'eede37f66a7a8978a19fa8e70980ce0fadf45657e3ab0f256727a65d88b267a0'),
 'consumer_defaults':(0x1506840,0x15069f2,'34189b04fb9454d33dbe002156516ed83a2d63ae8e98c63b88a6d87119287c71'),
 'consumer_large':(0x15a3b90,0x15a6509,'7995f7af57e2be27ca6ed1e307d9bcce9d6140f72b0ff0cf0804d7f09e5505fb')}
ACCESSOR=0x1568d80
CONFIG_SLOT=0x64e0918
CONFIG_OBJECT=0x64f06c0
ACCESSOR_CELL=0x64f01b0
DESCRIPTOR_ARRAY=0x6410ce8
DESCRIPTOR_COUNT=79
NAMES=['Ec','DummyTokyo','DummyTokyo2','GaOnchain','GbOnchain',
 'NodeTestnet','NodeTestnet2','NodeTestnet3','NodeTestnet4','Ea',
 'Ea2','Ea3','EaMm','EaTx','HeavyTestnet',
 'HeavyMainnet','Eb','Ed','Ee','SoloTestnet',
 'SoloMainnet','LockerTestnet','LockerMainnet','RpcTestnet','RpcSandbox',
 'RpcMainnet','RpcMainnet2','Sa','Sb','Sc',
 'Sd','WebSandbox','SoloSandbox','NvTestnet','NvTestnet2',
 'NvMainnet','NvMainnet2','NvMainnet3','JoinMainnet','DummyNv',
 'FBinSpot','FBinSpot2','FBinSpot3','FBinSpot4','FBinSpot5',
 'FBinSpot6','FBinSpot7','FBinSpot8','FBinPerp','FBinPerp2',
 'FOkexSpot','FOkexSpot2','FOkexPerp','FHuobiSpot','FHuobiSpot2',
 'FHuobiSpot3','FHuobiSpot4','FHuobiPi','FHuobiPerp','FCobSpot',
 'FKraSpot','FBybitSpot','ScratchDummy','ScratchCron','OBinSpot',
 'FHlPerp','GaHlPerp','GaHlPerp2','GaHlPerp3','GbHlPerp',
 'GbHlPerp2','GbHlPerp3','GcHlPerp','GcHlPerp2','GdHlPerp',
 'GdHlPerp2','GsHlPerp','EaHlPerp','EbHlPerp']
ANCHORS={5:'NodeTestnet',18:'Ee',32:'SoloSandbox',33:'NvTestnet',62:'ScratchDummy',63:'ScratchCron'}
FLAG_STRING_VA=0x468b0f
FLAG_STRING=b'assertion failed: !is_live'
FLAG_EMIT_SLOT=0x64df730
LIMITS=('Pair result, its static boundaries, and the large consumer\'s first branch on the '
 'cached flag byte only. The pair\'s downstream semantic label '
 '(what the constant 2 counts or limits and what the boolean means beyond that branch) is NOT established '
 'by these bytes; the defaults consumer is recorded as a boundary for the first component only. '
 'The configured-name-to-tag classifier stage is context owned by open PRs '
 '#2042/#2054 and is cited here, not re-derived beyond the descriptor order and its anchors. '
 'No captured code executed, no runtime value, complete caller recovery (the accessor is '
 'reached through its lazy-static cell, not direct calls), #94 correspondence, or '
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
    _exact_int(ACCESSOR, "accessor", 1 << 512, -(1 << 512))
    _exact_int(ACCESSOR_CELL, "accessor cell", 1 << 512, -(1 << 512))
    _exact_dict(ANCHORS, "anchors")
    _exact_pinned(ANCHORS, "anchors")
    _exact_int(CONFIG_OBJECT, "config object", 1 << 512, -(1 << 512))
    _exact_int(CONFIG_SLOT, "config slot", 1 << 512, -(1 << 512))
    _exact_int(DESCRIPTOR_ARRAY, "descriptor array", 1 << 512, -(1 << 512))
    _exact_int(DESCRIPTOR_COUNT, "descriptor count", 1 << 512, -(1 << 512))
    _exact_int(FLAG_EMIT_SLOT, "flag emit slot", 1 << 512, -(1 << 512))
    _exact_bytes(FLAG_STRING, "flag string")
    _exact_int(FLAG_STRING_VA, "flag string va", 1 << 512, -(1 << 512))
    _exact_str(LIMITS, "limits")
    _exact_list(NAMES, "names")
    _exact_pinned(NAMES, "names")
    _exact_dict(OWNERS, "owners")
    _exact_pinned(OWNERS, "owners")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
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
    accessor_hits=[]
    for a,i,v in struct.iter_unpack('<QQq',data[sec['offset']:sec['offset']+sec['size']]):
        by_offset.setdefault(a,[]).append((i,v))
        if v==ACCESSOR:
            accessor_hits.append(a)
    return by_offset,accessor_hits


def accessor_constants(body):
    _exact_image_data(body, "body")
    if len(body)!=86 or body[0x05:0x08]!=b'\x48\x8b\x1d':
        raise ValueError('accessor config slot load changed')
    slot=0x1568d85+7+struct.unpack_from('<i',body,0x08)[0]
    if slot!=CONFIG_SLOT:
        raise ValueError('accessor config slot load changed')
    if body[0x0c:0x0f]!=b'\x8b\x43\x50':
        raise ValueError('accessor guard load changed')
    if body[0x0f:0x13]!=b'\x85\xc0\x75\x13':
        raise ValueError('accessor guard branch changed')
    if body[0x13:0x17]!=b'\x0f\xb6\x43\x48':
        raise ValueError('accessor tag load changed')
    if body[0x17]!=0x24 or body[0x19]!=0x3c or body[0x1b:0x1e]!=b'\x0f\x95\xc2':
        raise ValueError('accessor mask/compare opcode changed')
    if body[0x1e]!=0xb0 or body[0x20:0x26]!=bytes.fromhex('4883c4105bc3'):
        raise ValueError('accessor result/return sequence changed')
    if body[0x32:0x36]!=b'\x48\x8d\x7b\x50':
        raise ValueError('accessor slow-path guard argument changed')
    if body[0x4e:0x50]!=b'\xff\x15' or 0x1568dce+6+struct.unpack_from('<i',body,0x50)[0]!=0x64df9f0:
        raise ValueError('accessor slow-path helper slot changed')
    constants={'config_slot':slot,'guard_offset':body[0x0e],'tag_offset':body[0x16],
               'mask':body[0x18],'compare':body[0x1a],'first':body[0x1f]}
    if (constants['mask'],constants['compare'],constants['first'])!=(0x7e,62,2):
        raise ValueError('accessor mask/compare/result constant changed')
    return constants


def _pin(body,base,va,hexbytes,what):
    _exact_image_data(body, "body")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(hexbytes, "hexbytes")
    _exact_str(what, "what")
    off=va-base;want=bytes.fromhex(hexbytes)
    if body[off:off+len(want)]!=want:
        raise ValueError(f'consumer flag {what} changed')


def consumer_flag_trace(data):
    """Pin the large consumer's use of the cached flag byte (cell+1).

    Byte-level pins only: the load of both cell bytes, the stack flag byte,
    the two branch sites on it, and the assertion-string emit block the
    flag-1 route reaches. No semantic label is attached.
    """
    _exact_image_data(data, "data")
    start,end,_=OWNERS['consumer_large']
    _,body=read(data,start,end-start)
    def at(va,n):
        return body[va-start:va-start+n]
    def rip_target(va,insn_len,disp_at):
        return va+insn_len+struct.unpack_from('<i',body,disp_at-start)[0]
    # Load: cmp byte [cell+0],0 / setne al / and al,[cell+1].
    _pin(body,start,0x15a3bc5,'803d','flag load cmp opcode')
    if rip_target(0x15a3bc5,7,0x15a3bc5+2)!=ACCESSOR_CELL or at(0x15a3bc5+6,1)!=b'\x00':
        raise ValueError('consumer flag load cmp target changed')
    _pin(body,start,0x15a3bcc,'0f95c0','flag load setne')
    _pin(body,start,0x15a3bcf,'2205','flag load and opcode')
    if rip_target(0x15a3bcf,6,0x15a3bcf+2)!=ACCESSOR_CELL+1:
        raise ValueError('consumer flag load and target changed')
    # Flag byte stored at [rsp+0x16]; derived (NOT flag OR input byte) at +0x15.
    _pin(body,start,0x15a3c55,'88442416','flag store')
    _pin(body,start,0x15a3c59,'3401','flag negate')
    _pin(body,start,0x15a3c5b,'0a464d','flag derived or')
    _pin(body,start,0x15a3c5e,'88442415','flag derived store')
    # Branch sites on the flag byte.
    branches=[]
    for site,jne in [(0x15a3f80,0x15a3f85),(0x15a4276,0x15a427b)]:
        _pin(body,start,site,'807c241600','branch cmp')
        _pin(body,start,jne,'0f85','branch jne opcode')
        branches.append({'site':hex(site),'target':hex(rip_target(jne,6,jne+2))})
    if [b['target'] for b in branches]!=['0x15a5afb','0x15a5b17']:
        raise ValueError('consumer flag branch target changed')
    # Emit block: lea rdi,string / mov esi,26 / call [emit slot].
    _pin(body,start,0x15a5b22,'488d3d','emit lea opcode')
    if rip_target(0x15a5b22,7,0x15a5b22+3)!=FLAG_STRING_VA:
        raise ValueError('consumer flag emit string target changed')
    _pin(body,start,0x15a5b30,'be1a000000','emit length')
    _pin(body,start,0x15a5b35,'ff15','emit call opcode')
    if rip_target(0x15a5b35,6,0x15a5b35+2)!=FLAG_EMIT_SLOT:
        raise ValueError('consumer flag emit slot changed')
    if read(data,FLAG_STRING_VA,len(FLAG_STRING))[1]!=FLAG_STRING:
        raise ValueError('consumer flag assertion string changed')
    return {'consumer':'consumer_large','flag_load':{'cmp':'0x15a3bc5','setne':'0x15a3bcc','and':'0x15a3bcf'},
            'flag_stack_offset':'0x16','derived_stack_offset':'0x15','branches':branches,
            'emit':{'string_va':hex(FLAG_STRING_VA),'string':FLAG_STRING.decode('ascii'),
                    'call_site':'0x15a5b35','call_slot':hex(FLAG_EMIT_SLOT)}}


def pair_for_tag(tag):
    """Observed accessor result: constant 2, and (tag & 0x7e) != 62 as the flag."""
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    _exact_tables()
    return (2,(tag & 0x7e)!=62)


def descriptor_entries(data,by_offset):
    _exact_image_data(data, "data")
    _exact_dict(by_offset, "by_offset")
    entries=[]
    for tag in range(DESCRIPTOR_COUNT):
        slot=DESCRIPTOR_ARRAY+tag*16
        found=by_offset.get(slot)
        if not found or len(found)!=1 or found[0][0]!=8:
            raise ValueError('descriptor relocation changed')
        pointer=found[0][1];length=struct.unpack_from('<Q',read(data,slot,16)[1],8)[0]
        raw=read(data,pointer,length)[1]
        try:
            name=raw.decode('ascii')
        except UnicodeDecodeError:
            raise ValueError('descriptor name bytes changed')
        entries.append({'tag':tag,'name':name,'pointer':pointer,'length':length})
    for tag,name in ANCHORS.items():
        if entries[tag]['name']!=name:
            raise ValueError('descriptor anchor changed')
    if [e['name'] for e in entries]!=NAMES:
        raise ValueError('descriptor name/order changed')
    return entries


def direct_callers(data):
    _exact_image_data(data, "data")
    text=next(s for s in sections(data) if s['name']=='.text')
    body=data[text['offset']:text['offset']+text['size']];base=text['address']
    count=0;index=body.find(b'\xe8')
    while index!=-1:
        if base+index+5+struct.unpack_from('<i',body,index+1)[0]==ACCESSOR:
            count+=1
        index=body.find(b'\xe8',index+1)
    return count


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    _,fs,_=fde_extents(data);fdes={(f['start'],f['end']):f for f in fs}
    by_offset,accessor_hits=relocations(data)
    if by_offset.get(CONFIG_SLOT)!=[(8,CONFIG_OBJECT)]:
        raise ValueError('config object relocation changed')
    if accessor_hits!=[ACCESSOR_CELL] or by_offset.get(ACCESSOR_CELL)!=[(8,ACCESSOR)]:
        raise ValueError('accessor relocation reference changed')
    body=read(data,ACCESSOR,86)[1];constants=accessor_constants(body)
    entries=descriptor_entries(data,by_offset)
    if direct_callers(data)!=0:
        raise ValueError('accessor direct caller appeared')
    owners=[]
    for role,(a,b,sha) in OWNERS.items():
        if (a,b) not in fdes:
            raise ValueError('scratch scope FDE changed')
        offset,raw=read(data,a,b-a)
        if hashlib.sha256(raw).hexdigest()!=sha:
            raise ValueError(f'scratch {role} body changed')
        records={}
        for kind in ['fde','cie']:
            va=fdes[(a,b)][kind];n=struct.unpack('<I',read(data,va,4)[1])[0]+4
            records[kind]={'va':hex(va),'bytes_hex':read(data,va,n)[1].hex()}
        owners.append({'role':role,'start':hex(a),'end':hex(b),'file_offset':hex(offset),'bytes':b-a,'sha256':sha,'frames':records})
    table=[]
    for entry in entries:
        first,flag=pair_for_tag(entry['tag'])
        table.append({'tag':entry['tag'],'name':entry['name'],'first':first,'flag':flag})
    flag_trace=consumer_flag_trace(data)
    return {'target_sha256':SHA,'owners':owners,'consumer_flag':flag_trace,
            'accessor':{'fde':'0x1568d80..0x1568dd6','config_slot':hex(CONFIG_SLOT),
                        'config_object':hex(CONFIG_OBJECT),'guard_offset':hex(constants['guard_offset']),
                        'tag_offset':hex(constants['tag_offset']),'mask':hex(constants['mask']),
                        'compare':constants['compare'],'first':constants['first'],
                        'slow_path_helper_slot':'0x64df9f0'},
            'descriptor_array':{'va':hex(DESCRIPTOR_ARRAY),'count':DESCRIPTOR_COUNT,
                                'anchors':{str(tag):name for tag,name in ANCHORS.items()}},
            'result_table':table,
            'relocation_cell':hex(ACCESSOR_CELL),'direct_callers':0,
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
                raise ValueError('native scratch FDE disagreement')
            lines.extend(rows)
            if role=='consumer_large':
                # No 10,617-byte objdump export is retained, but the flag
                # trace sites are validated as native instruction starts.
                asm=subprocess.check_output(['objdump','-d','-M','intel','--insn-width=16',f'--start-address={a:#x}',f'--stop-address={b:#x}',str(snapshot)],text=True)
                ins=decode_export(asm,a,b,read(data,a,b-a)[1])
                required=[0x15a3bc5,0x15a3bcc,0x15a3bcf,0x15a3c55,0x15a3c59,0x15a3c5b,0x15a3c5e,
                          0x15a3f80,0x15a3f85,0x15a4276,0x15a427b,0x15a5b22,0x15a5b30,0x15a5b35]
                if not set(required)<=set(ins):
                    raise ValueError('scratch flag trace site not native instruction start')
                continue
            asm=subprocess.check_output(['objdump','-d','-M','intel','--insn-width=16',f'--start-address={a:#x}',f'--stop-address={b:#x}',str(snapshot)],text=True)
            ins=decode_export(asm,a,b,read(data,a,b-a)[1])
            required={'accessor':[0x1568d85,0x1568d8c,0x1568d93,0x1568d97,0x1568d99,0x1568d9b,0x1568d9e,0x1568db2,0x1568dce],
                      'consumer_defaults':[0x1506840,0x150685e,0x150686e]}[role]
            if not set(required)<=set(ins):
                raise ValueError('scratch evidence site not native instruction start')
            (output/f'{role}.objdump.txt').write_bytes(asm.replace(str(snapshot),'<authenticated-node115>').encode('utf-8'))
    (output/'frames.txt').write_bytes(('\n'.join(lines)+'\n').encode('utf-8'))
    (output/'records.json').write_bytes((json.dumps(report,indent=2)+'\n').encode('utf-8'))
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=Path,default=TARGET)
    p.add_argument('--output',type=Path,default=ROOT/'work/scratch-pair115')
    args=p.parse_args();report=generate(args.binary,args.output)
    print(json.dumps({'functions':len(report['owners']),'bytes':sum(x['bytes'] for x in report['owners']),'executed':False}))
