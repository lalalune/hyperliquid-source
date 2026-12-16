#!/usr/bin/env python3
"""Verify the two node-115 ABCI task owner capture origins without running it."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone
from capstone import x86_const as xc

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIZE = 105896032
PARENT = (0x2CB6500, 0x2CBBBDF)
CONSTRUCTOR = (0x5A6CBC0, 0x5A6CFA7)
ALLOCATOR = (0x6355830, 0x63558F2)

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import fde_extents
from abci_compact_root115 import relative_relocations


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
    _exact_tuple(ALLOCATOR, "allocator")
    _exact_pinned(ALLOCATOR, "allocator")
    _exact_tuple(CONSTRUCTOR, "constructor")
    _exact_pinned(CONSTRUCTOR, "constructor")
    _exact_tuple(PARENT, "parent")
    _exact_pinned(PARENT, "parent")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_int(SIZE, "size", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")

def require(ok, message):
    _exact_bool(ok, "ok")
    _exact_str(message, "message")
    if not ok:
        raise ValueError(message)


def file_bytes(secs, data, va, size):
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    rows = [s for s in secs if s['type'] != 8 and s['address'] <= va
            and va + size <= s['address'] + s['size']]
    require(len(rows) == 1, f'ambiguous or absent file-backed VA {va:#x}')
    row = rows[0]
    off = row['offset'] + va - row['address']
    return off, bytes(data[off:off + size])


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    require(len(data) == SIZE, 'wrong node #115 file size')
    digest = hashlib.sha256(data).hexdigest()
    require(digest == SHA, 'wrong node #115 SHA-256')
    secs = sections(data)
    _, frames, _ = fde_extents(data)
    by_start = {frame['start']: frame for frame in frames}
    require(len(by_start) == len(frames), 'duplicate FDE starts')

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    decoded = {}
    fde_rows = []
    for label, (start, end) in (('parent', PARENT), ('task_constructor', CONSTRUCTOR),
                                ('small_allocator', ALLOCATOR)):
        frame = by_start.get(start)
        require(frame is not None and frame['end'] == end,
                f'{label}: FDE extent changed')
        off, body = file_bytes(secs, data, start, end - start)
        cursor = start
        for insn in md.disasm(body, start):
            require(insn.address == cursor, f'{label}: decode gap at {cursor:#x}')
            decoded[insn.address] = insn
            cursor += insn.size
        require(cursor == end, f'{label}: incomplete FDE decode')
        fde_rows.append({'label': label, 'start': hex(start), 'end_exclusive': hex(end),
                         'file_offset': hex(off), 'size': end - start,
                         'sha256': hashlib.sha256(body).hexdigest()})

    # These anchors pin the allocation-size request, copy, and storage of the
    # newly returned allocation in the second owner field.
    expected = {
        0x2CB865D: 'bff0060000',       # edi = 0x6f0
        0x2CB8662: 'ff15186e8203',     # indirect size-request boundary
        0x2CB8671: '4989c7',           # preserve returned pointer in r15
        0x2CB867C: 'baf0060000',       # copy length = 0x6f0
        0x2CB8681: '4889c7',
        0x2CB8684: '4889ee',
        0x2CB8687: 'ff157b6e8203',     # indirect copy boundary
        0x2CB868D: '4c89bbe80a0000',   # parent +0xae8 = new allocation
        0x2CB8863: '488bb340080000',   # rsi = existing parent +0x840
        0x2CB886A: 'f048ff06',         # retain first pointer before task build
        0x2CB8887: '488b93e80a0000',   # rdx = parent +0xae8
        0x2CB8912: '4c89e7',           # rdi = task context
        0x2CB8915: 'ff153deb8203',     # call task constructor through GOT
        0x6355834: '4881ff00100000',   # allocator's small-size branch threshold
        0x6355848: '488d4707',         # size rounded up before class lookup
        0x6355853: '48c1e803',         # divide rounded request by eight
        0x635588D: '488b9060030000',   # current per-thread class cursor
        0x6355894: '488b32',           # next returned block pointer
        0x6355897: '4c8d4208',         # cursor advances one entry
        0x63558A4: '4c898060030000',   # commit advanced cursor
        0x63558BB: '4889f0',           # return selected block pointer
        0x63558BE: 'c3',
        0x63558C0: 'e9abe1ffff',        # slow refill path
        0x5A6CBDE: '4989f6',           # constructor saves rsi owner
        0x5A6CBE4: '4889742468',       # temporary first-owner copy
        0x5A6CBE9: '4889542438',       # temporary second-owner copy
        0x5A6CD71: '4c89b424f8000000', # first owner -> task +0x78
        0x5A6CE17: '488b442438',       # reload second-owner argument
        0x5A6CE1C: '4889842428010000', # second owner -> task +0xa8
        0x5A6CC20: '0f1180100b0000',   # separate task backing object init
        0x5A6CE24: 'bfb8000000',       # task allocation size = 0xb8
        0x5A6CE3B: '488db42480000000', # task source begins at stack +0x80
        0x5A6CE43: 'bab8000000',       # task copy length = 0xb8
        0x5A6CE48: '4889c7',
        0x5A6CE4B: 'ff15b726a700',     # indirect copy boundary
    }
    anchors = []
    for va, encoded in expected.items():
        raw = bytes.fromhex(encoded)
        file_offset, actual = file_bytes(secs, data, va, len(raw))
        require(actual == raw, f'anchor bytes changed at {va:#x}')
        insn = decoded.get(va)
        require(insn is not None and insn.bytes == raw,
                f'anchor is not an instruction at {va:#x}')
        anchors.append({'va': hex(va), 'file_offset': hex(file_offset), 'bytes': raw.hex()})

    # The parent loads the existing owner into RSI, then the separately
    # allocated owner into RDX. Neither argument register is overwritten before
    # the constructor call, and the constructor receives the expected GOT target.
    for va, reg in ((0x2CB8863, xc.X86_REG_RSI), (0x2CB8887, xc.X86_REG_RDX)):
        insn = decoded[va]
        require(insn.mnemonic == 'mov' and insn.operands[0].reg == reg,
                f'owner argument register changed at {va:#x}')
        call = decoded[0x2CB8915]
        for op in insn.operands[1:]:
            if op.type == xc.X86_OP_MEM:
                require(op.mem.base == xc.X86_REG_RBX, 'unexpected parent base')
    between = [insn for va, insn in decoded.items() if 0x2CB8863 < va < 0x2CB8915]
    require(not any(op.type == xc.X86_OP_REG and op.reg == xc.X86_REG_RSI
                    and op.access & xc.CS_AC_WRITE
                    for insn in between for op in insn.operands),
            'first owner argument register is overwritten before constructor')
    require(not any(op.type == xc.X86_OP_REG and op.reg == xc.X86_REG_RDX
                    and op.access & xc.CS_AC_WRITE
                    for insn in decoded.values() if 0x2CB8887 < insn.address < 0x2CB8915
                    for op in insn.operands),
            'second owner argument register is overwritten before constructor')

    call = decoded[0x2CB8915]
    require(call.operands[0].type == xc.X86_OP_MEM
            and call.operands[0].mem.base == xc.X86_REG_RIP,
            'task constructor call is no longer RIP-indirect')
    slot = call.address + call.size + call.operands[0].mem.disp
    relocation = relative_relocations(data, secs, [slot])[slot][0]
    require(relocation == CONSTRUCTOR[0], 'task constructor relocation changed')

    allocation_call = decoded[0x2CB8662]
    alloc_slot = allocation_call.address + allocation_call.size + allocation_call.operands[0].mem.disp
    alloc_target = relative_relocations(data, secs, [alloc_slot])[alloc_slot][0]
    require(alloc_target == ALLOCATOR[0], 'allocation helper relocation changed')
    copy_call = decoded[0x2CB8687]
    copy_slot = copy_call.address + copy_call.size + copy_call.operands[0].mem.disp
    rela = [s for s in secs if s['name'] == '.rela.dyn' and s['type'] == 4]
    require(len(rela) == 1 and rela[0]['size'] % 24 == 0,
            'dynamic relocation table is absent or malformed')
    copy_relocations = [entry for entry in struct.iter_unpack(
        '<QQq', data[rela[0]['offset']:rela[0]['offset'] + rela[0]['size']])
        if entry[0] == copy_slot]
    require(len(copy_relocations) == 1, 'copy helper relocation is ambiguous')
    _, copy_info, _ = copy_relocations[0]
    require((copy_info & 0xFFFFFFFF) == 6, 'copy helper is not R_X86_64_GLOB_DAT')
    symbol_index = copy_info >> 32
    dynsyms = [s for s in secs if s['name'] == '.dynsym' and s['type'] == 11]
    require(len(dynsyms) == 1 and dynsyms[0]['size'] % 24 == 0,
            'dynamic symbol table is absent or unsupported')
    dynsym = dynsyms[0]
    dynstrs = [s for s in secs if s['name'] == '.dynstr' and s['type'] != 8]
    require(len(dynstrs) == 1,
            'dynamic string table is not file-backed')
    dynstr = dynstrs[0]
    symbols = data[dynsym['offset']:dynsym['offset'] + dynsym['size']]
    require(symbol_index * 24 + 24 <= len(symbols), 'copy symbol index is out of range')
    name_offset = struct.unpack_from('<I', symbols, symbol_index * 24)[0]
    strings = data[dynstr['offset']:dynstr['offset'] + dynstr['size']]
    require(name_offset < len(strings), 'copy symbol name is out of range')
    name_end = strings.find(b'\0', name_offset)
    require(name_end >= 0, 'copy symbol name is unterminated')
    copy_symbol = strings[name_offset:name_end].decode('ascii')
    require(copy_symbol == 'memcpy', 'second-owner copy helper is not memcpy')
    slow_target = (0x63558C0 + len(bytes.fromhex('e9abe1ffff'))
                   + struct.unpack('<i', bytes.fromhex('e9abe1ffff')[1:])[0])
    require(slow_target == 0x6353A70, 'allocator slow-path target changed')

    # The constructor copies its caller's two owner pointers into different
    # fields of the 0xb8-byte callback task. RSI was saved from the first input;
    # RDX's saved value is reloaded into task offset +0xa8.
    require(decoded[0x5A6CBDE].operands[0].reg == xc.X86_REG_R14
            and decoded[0x5A6CBDE].operands[1].reg == xc.X86_REG_RSI,
            'constructor first-owner capture changed')
    require(decoded[0x5A6CBE4].operands[1].reg == xc.X86_REG_RSI,
            'constructor first-owner staging changed')
    require(decoded[0x5A6CBE9].operands[1].reg == xc.X86_REG_RDX
            and decoded[0x5A6CE17].operands[1].mem.disp == 0x38,
            'constructor second-owner staging changed')
    projection_path = ROOT / 'research/work-items/RE-017-abci-compact-root-115/parent_projection.tsv'
    projection = projection_path.read_text(encoding='utf-8')
    expected_projection = (
        'stage\tinput_offset\tsource_base\tdestination_base\tcopy_size\toutput_offset\n'
        '1\t0xdd8\t0x738\t0x3210\t0x6b8\t0x38b0\n'
        '2\t0x38b0\t0x3210\t0x2740\t0x7f0\t0x2de0\n'
        '3\t0x2de0\t0x2740\t0x1f50\t0x7f0\t0x25f0\n'
        '4\t0x25f0\t0x1f50\t0x1a0\t0x6b8\t0x840\n')
    require(projection == expected_projection,
            'existing parent-owner projection changed; re-review pointer provenance')

    # The constructor copies the caller argument block into the task object.
    # The parent evidence shows RSI/RDX are the two distinct input origins;
    # these corresponding captured offsets are pinned by existing handoff bytes.
    return {
        'artifact_sha256': SHA,
        'coordinates': 'ELF link-time virtual addresses before rebasing',
        'fdes': fde_rows,
        'anchors': anchors,
        'constructor_call': {'site': hex(call.address), 'got_slot': hex(slot),
                             'relative_relocation_addend': hex(relocation)},
        'owner_origins': {
            'root_apply_owner': {
                'parent_slot': '0x840', 'constructor_argument': 'rsi',
                'origin': 'existing pointer copied from incoming +0xdd8 through the four recorded parent copies',
                'parent_site': '0x2cb8863'},
            'result_write_owner': {
                'parent_slot': '0xae8', 'constructor_argument': 'rdx',
                'origin': 'fresh 0x6f0-byte allocation copied from parent stack and saved at +0xae8',
                'allocation_request_site': '0x2cb865d',
                'copy_site': '0x2cb8687', 'save_site': '0x2cb868d'},
        },
        'allocator': {
            'call_site': hex(allocation_call.address), 'got_slot': hex(alloc_slot),
            'relative_relocation_addend': hex(alloc_target),
            'fast_path': 'size-class cursor selects a pointer and advances the cursor',
            'slow_refill_target': hex(slow_target),
        },
        'copy_helper': {'call_site': hex(copy_call.address), 'got_slot': hex(copy_slot),
                        'relocation_type': 'R_X86_64_GLOB_DAT', 'symbol': copy_symbol,
                        'dynamic_symbol_index': symbol_index},
        'conclusion': (
            'The captured owner arguments have separate origins: one is an existing '
            'pointer retained from parent +0x840, while the other is returned by the '
            'node #115 size-class allocation path and stored at parent +0xae8. The '
            'selected allocator fast path advances its per-thread size-class cursor. '
            'Pointer inequality follows under successful allocation, valid owner '
            'liveness and the allocator non-overlap contract; this packet does not '
            'prove runtime pointer values or fully analyze the slow refill path.'),
        'limitations': (
            'Static pointer provenance, not runtime observation. The selected allocator '
            'fast path is pinned, while its slow refill and copy-helper semantics remain '
            'boundaries here; no runtime identity, '
            'scheduler execution, later alias mutation, or persistence is proved. The '
            'existing owner projection is reused as context and is not re-counted as a '
            'newly mapped path.'),
        'reused_context': {
            'path': 'research/work-items/RE-017-abci-compact-root-115/parent_projection.tsv',
            'sha256': hashlib.sha256(projection.encode('utf-8')).hexdigest(),
            'role': 'existing pointer provenance; not re-counted as new work'},
    }


def generate(out):
    _exact_path_or_text(out, "out")
    _exact_tables()
    report = analyze(TARGET.read_bytes())
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'evidence.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n',
                                        encoding='utf-8')
    (out / 'anchors.tsv').write_text(
        'va\tfile_offset\tbytes\n' + ''.join(
            f"{row['va']}\t{row['file_offset']}\t{row['bytes']}\n"
            for row in report['anchors']), encoding='utf-8')
    print(f"verified {len(report['fdes'])} FDEs and {len(report['anchors'])} anchors; "
          f"constructor slot {report['constructor_call']['got_slot']} -> "
          f"{report['constructor_call']['relative_relocation_addend']}")


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    generate(parser.parse_args().out)


if __name__ == '__main__':
    main()
