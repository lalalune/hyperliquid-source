#!/usr/bin/env python3
"""Offline verifier and negative-control suite for RE-001-i3917-bridge-abi-and-state-serialize."""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))

from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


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
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(ROOT, "root")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA, "target sha")

def sha256_bytes(data: bytes) -> str:
    _exact_image_data(data, "data")
    return hashlib.sha256(data).hexdigest()


def parse_obj(path: Path):
    _exact_path(path, "path")
    d = path.read_bytes()
    e_shoff = struct.unpack_from('<Q', d, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', d, 58)
    shs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        (
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
            sh_link, sh_info, sh_addralign, sh_entsize,
        ) = struct.unpack_from('<IIQQQQIIQQ', d, o)
        shs.append({
            'idx': i, 'name_off': sh_name, 'type': sh_type, 'flags': sh_flags,
            'offset': sh_offset, 'size': sh_size, 'info': sh_info, 'entsize': sh_entsize,
        })
    st = shs[e_shstrndx]
    strtab = d[st['offset']:st['offset'] + st['size']]
    for s in shs:
        end = strtab.index(b'\x00', s['name_off'])
        s['name'] = strtab[s['name_off']:end].decode('utf-8', 'replace')
    relas = {}
    for s in shs:
        if s['type'] == 4:
            rels = []
            for ro in range(s['offset'], s['offset'] + s['size'], s['entsize']):
                r_offset, r_info, r_addend = struct.unpack_from('<QQq', d, ro)
                rels.append({
                    'offset': int(r_offset),
                    'width': 4,
                    'kind': int(r_info & 0xffffffff),
                    'addend': int(r_addend),
                })
            relas[s['info']] = rels
    return [
        (s['name'], d[s['offset']:s['offset'] + s['size']], relas.get(s['idx'], []))
        for s in shs
        if s['name'].startswith('.text.') and s['size'] > 0
    ]


def verify_records(target_bytes: bytes, doc: dict, bodies: bytes):
    _exact_image_data(target_bytes, "target_bytes")
    _exact_dict(doc, "doc")
    _exact_image_data(bodies, "bodies")
    if sha256_bytes(target_bytes) != TARGET_SHA:
        raise ValueError('Target ELF SHA-256 mismatch')
    if doc['target']['sha256'] != TARGET_SHA:
        raise ValueError('records.json target SHA-256 mismatch')
    if sha256_bytes(bodies) != doc['summary']['bodies_bin_sha256']:
        raise ValueError('bodies.bin SHA-256 mismatch')

    secs = {s['name']: s for s in sections(target_bytes)}
    ttext = secs['.text']
    tro = secs['.rodata']
    _, raw_fdes = eh_frame_records(target_bytes, list(secs.values()))
    fdes = {row['start']: row['end'] for row in raw_fdes}

    seen = []
    for rec in doc['records']:
        s, e, sz = rec['start'], rec['end'], rec['size']
        if e - s != sz or fdes.get(s) != e:
            raise ValueError(f'FDE extent mismatch for {rec["id"]}: {hex(s)}..{hex(e)}')
        for ps, pe in seen:
            if s < pe and e > ps:
                raise ValueError(f'Overlapping record {rec["id"]}')
        seen.append((s, e))

        toff = ttext['offset'] + s - ttext['address']
        tbody = target_bytes[toff:toff + sz]
        if sha256_bytes(tbody) != rec['target_body_sha256']:
            raise ValueError(f'Target body SHA-256 mismatch for {rec["id"]}')

        sbody = bodies[rec['source_offset']:rec['source_offset'] + sz]
        if len(sbody) != sz or sha256_bytes(sbody) != rec['source_body_sha256']:
            raise ValueError(f'Source body SHA-256 mismatch for {rec["id"]}')

        res = compare(sbody, tbody, rec['relocations'])
        if not res['relocation_qualified'] or res != rec['comparison']:
            raise ValueError(f'Comparison mismatch for {rec["id"]}')

        for anc in rec.get('rodata_anchors', []):
            rva = int(anc['rodata_va'], 16)
            roff = tro['offset'] + rva - tro['address']
            raw = target_bytes[roff:roff + len(anc['field'])]
            if raw != anc['field'].encode('ascii'):
                raise ValueError(f'Rodata anchor mismatch for {anc}')

        for cva_hex in rec.get('direct_callers_in_0x4526230', []):
            cva = int(cva_hex, 16)
            coff = ttext['offset'] + cva - ttext['address']
            if target_bytes[coff] != 0xe8:
                raise ValueError(f'Expected CALL opcode at {cva_hex}')
            rel = struct.unpack_from('<i', target_bytes, coff + 1)[0]
            if cva + 5 + rel != s:
                raise ValueError(f'Caller {cva_hex} target mismatch for {rec["id"]}')

    return len(doc['records'])


def run_negative_controls(target_bytes: bytes, doc: dict, bodies: bytes):
    _exact_image_data(target_bytes, "target_bytes")
    _exact_dict(doc, "doc")
    _exact_image_data(bodies, "bodies")
    secs = {s['name']: s for s in sections(target_bytes)}
    ttext = secs['.text']
    controls = {}

    # NC1: flipped non-relocation byte in first-party 0x44d27a0 must fail relocation_qualified
    rec0 = doc['records'][0]
    s0, sz0 = rec0['start'], rec0['size']
    tbody0 = target_bytes[ttext['offset'] + s0 - ttext['address']:ttext['offset'] + s0 - ttext['address'] + sz0]
    sbody0 = bytearray(bodies[rec0['source_offset']:rec0['source_offset'] + sz0])
    sbody0[0] ^= 0x01
    res_flip = compare(bytes(sbody0), tbody0, rec0['relocations'])
    assert not res_flip['relocation_qualified'] and 0 in res_flip['non_relocation_difference_offsets']
    controls['NC1_non_reloc_byte_flip_rejected'] = True

    # NC2: truncated source extent must raise ValueError
    try:
        compare(bytes(sbody0[:-1]), tbody0, rec0['relocations'])
        raise AssertionError('Truncated body unexpectedly accepted')
    except ValueError:
        controls['NC2_truncated_extent_rejected'] = True

    # NC3: out-of-bounds relocation must raise ValueError
    bad_relocs = list(rec0['relocations']) + [{'offset': sz0 - 2, 'width': 4, 'kind': 2, 'addend': -4}]
    try:
        compare(bodies[rec0['source_offset']:rec0['source_offset'] + sz0], tbody0, bad_relocs)
        raise AssertionError('Out-of-bounds relocation unexpectedly accepted')
    except ValueError:
        controls['NC3_oob_relocation_rejected'] = True

    # NC4: overlapping relocation must raise ValueError
    ovlp_relocs = list(rec0['relocations']) + [dict(rec0['relocations'][0])]
    try:
        compare(bodies[rec0['source_offset']:rec0['source_offset'] + sz0], tbody0, ovlp_relocs)
        raise AssertionError('Overlapping relocation unexpectedly accepted')
    except ValueError:
        controls['NC4_overlapping_relocation_rejected'] = True

    # NC5: corrupted target ELF digest must raise ValueError
    bad_target = bytearray(target_bytes[:64])
    bad_target[0] ^= 0xff
    try:
        verify_records(bytes(bad_target), doc, bodies)
        raise AssertionError('Corrupted target digest unexpectedly accepted')
    except ValueError:
        controls['NC5_corrupted_target_digest_rejected'] = True

    # NC6: corrupted rodata anchor in 0x44d27a0 must raise ValueError
    bad_doc = json.loads(json.dumps(doc))
    bad_doc['records'][0]['rodata_anchors'][0]['field'] = 'eth_id_to_deposit_voteX'
    try:
        verify_records(target_bytes, bad_doc, bodies)
        raise AssertionError('Corrupted rodata anchor unexpectedly accepted')
    except ValueError:
        controls['NC6_corrupted_rodata_anchor_rejected'] = True

    # NC7: flipped non-relocation byte in each of the 4 ABI encoders must fail
    for rec in doc['records'][1:]:
        s, sz = rec['start'], rec['size']
        tb = target_bytes[ttext['offset'] + s - ttext['address']:ttext['offset'] + s - ttext['address'] + sz]
        sb = bytearray(bodies[rec['source_offset']:rec['source_offset'] + sz])
        sb[0] ^= 0x01
        r = compare(bytes(sb), tb, rec['relocations'])
        assert not r['relocation_qualified']
    controls['NC7_all_abi_encoders_byte_flip_rejected'] = True

    return controls


def rebuild_and_verify(doc: dict, bodies: bytes):
    _exact_dict(doc, "doc")
    _exact_image_data(bodies, "bodies")
    with tempfile.TemporaryDirectory(prefix='re001-i3917-b1-') as tmp:
        env = os.environ.copy()
        env['RUSTFLAGS'] = '-C save-temps'
        env['CARGO_BUILD_JOBS'] = '4'
        for hname, obj_prefix in [('harness_state', 'hl_node115_serialize_wave5_census'), ('harness_abi', 'proto_bridge_abi')]:
            tdir = Path(tmp) / hname
            env['CARGO_TARGET_DIR'] = str(tdir)
            subprocess.run(
                [
                    'cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                    '--manifest-path', str(PACKET_DIR / hname / 'Cargo.toml'),
                ],
                check=True,
                env=env,
            )
            objs = [
                p for p in sorted((tdir / 'release/deps').glob(f'{obj_prefix}-*.rcgu.o'))
                if not p.name.endswith('.rcgu.o.rcgu.o')
            ]
            for rec in doc['records']:
                if rec['harness'] != hname:
                    continue
                expected_body = bodies[rec['source_offset']:rec['source_offset'] + rec['size']]
                found = False
                for obj in objs:
                    for sname, code, rels in parse_obj(obj):
                        if len(code) == rec['size'] and code == expected_body and rels == rec['relocations']:
                            found = True
                            break
                    if found:
                        break
                if not found:
                    raise ValueError(f'Offline rebuild did not reproduce {rec["id"]}')


def main():
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    args = ap.parse_args()

    target_bytes = (ROOT / TARGET_REL).read_bytes()
    doc = json.loads((PACKET_DIR / 'records.json').read_text())
    bodies = (PACKET_DIR / 'bodies.bin').read_bytes()

    count = verify_records(target_bytes, doc, bodies)
    controls = run_negative_controls(target_bytes, doc, bodies) if args.self_test else {}
    if args.rebuild:
        rebuild_and_verify(doc, bodies)
    print(json.dumps({
        'packet': doc['packet'],
        'verified_records': count,
        'total_bytes': doc['summary']['total_bytes'],
        'first_party_bytes': doc['summary']['first_party_bytes'],
        'vendored_bytes': doc['summary']['vendored_bytes'],
        'negative_controls': controls,
        'rebuilt': bool(args.rebuild),
    }, indent=2))


if __name__ == '__main__':
    main()
