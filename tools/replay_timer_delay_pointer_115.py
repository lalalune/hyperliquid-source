#!/usr/bin/env python3
"""Verify the selected node #115 replay timer f64 input pointer flow; never run the target."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-017-node115-replay-timer-delay-pointer'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE_COMMIT = 'e1528748a34c6ef79736ba16002caadbdff163a4'
FDE_SPECS = {
    'tracker_drain': (0x5afa030, 0x5afa1ee),
    'timer_map_apply': (0x4de0540, 0x4de0907),
    'flat_map_walk': (0x57f1690, 0x57f1874),
    'entry_timer_compare': (0x57d44d0, 0x57d4aea),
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
    _exact_int(CS_ARCH_X86, "cs arch x86", 1 << 512, -(1 << 512))
    _exact_int(CS_MODE_64, "cs mode 64", 1 << 512, -(1 << 512))
    _exact_dict(FDE_SPECS, "fde specs")
    _exact_pinned(FDE_SPECS, "fde specs")
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_str(SOURCE_COMMIT, "source commit")
    _exact_path(TARGET, "target")

def decode_window(body, start, end):
    _exact_image_data(body, "body")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    insns = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, start))
    if sum(i.size for i in insns) != end - start:
        raise ValueError(f'incomplete instruction decode for {start:#x}..{end:#x}')
    return {i.address: i for i in insns}


def verify(data, authenticate=True):
    _exact_image_data(data, "data")
    _exact_bool(authenticate, "authenticate")
    if authenticate and hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('node #115 target digest mismatch')
    secs = sections(data)

    def read(va, count):
        maps = [s for s in secs if s['type'] != 8 and s['address'] <= va
                and va + count <= s['address'] + s['size']]
        if len(maps) != 1:
            raise ValueError(f'ambiguous or missing VA mapping: {va:#x}+{count:#x}')
        sec = maps[0]
        offset = sec['offset'] + va - sec['address']
        return data[offset:offset + count], offset

    _, fdes = eh_frame_records(data)
    windows = {}
    for name, (start, end) in FDE_SPECS.items():
        matches = [f for f in fdes if f['start'] == start and f['end'] == end]
        if len(matches) != 1:
            raise ValueError(f'exact {name} FDE missing')
        body, file_offset = read(start, end - start)
        windows[name] = dict(start=start, end=end, file_offset=file_offset,
                             body=body, instructions=decode_window(body, start, end),
                             fde=matches[0])

    anchors = {
        'tracker_drain': {
            0x5afa03e: ('mov', 'r14, rsi'),
            0x5afa044: ('lea', 'rdi, [rsi + 0x60]'),
            0x5afa06a: ('lea', 'rsi, [r14 + 0x88]'),
            0x5afa07f: ('mov', 'qword ptr [rsp + 0x18], rsi'),
            0x5afa09d: ('mov', 'rsi, rsp'),
            0x5afa0a0: ('call', '0x4de0540'),
        },
        'timer_map_apply': {
            0x4de0562: ('jno', '0x4de05f7'),
            0x4de05f7: ('mov', 'rdi, rbx'),
            0x4de05fa: ('call', '0x57f1690'),
        },
        'flat_map_walk': {
            0x57f169e: ('mov', 'qword ptr [rsp + 0x10], rsi'),
            0x57f16ec: ('mov', 'rsi, rbp'),
            0x57f16f2: ('mov', 'rdi, qword ptr [rsp + 0x10]'),
            0x57f16f7: ('call', '0x57d44d0'),
        },
        'entry_timer_compare': {
            0x57d4503: ('mov', 'r13, qword ptr [rdi]'),
            0x57d4506: ('mov', 'qword ptr [rsp + 0x78], rdi'),
            0x57d450b: ('mov', 'rax, qword ptr [rdi + 0x18]'),
            0x57d450f: ('movsd', 'xmm0, qword ptr [rax]'),
        },
    }
    for name, expected in anchors.items():
        insns = windows[name]['instructions']
        for pc, pair in expected.items():
            insn = insns.get(pc)
            if insn is None or (insn.mnemonic, insn.op_str) != pair:
                raise ValueError(f'{name} instruction changed at {pc:#x}')

    # The selected no-overflow branch reaches the flat-map call without changing RSI.
    branch = windows['timer_map_apply']['instructions'][0x4de0562]
    if branch.mnemonic != 'jno' or branch.op_str != '0x4de05f7':
        raise ValueError('selected timer branch changed')
    between = [i for pc, i in windows['timer_map_apply']['instructions'].items()
               if 0x4de05f7 <= pc < 0x4de05fa]
    if [(i.address, i.mnemonic, i.op_str) for i in between] != [
            (0x4de05f7, 'mov', 'rdi, rbx')]:
        raise ValueError('flat-map handoff no longer preserves the context pointer')

    rela = next(s for s in secs if s['name'] == '.rela.dyn')
    relocs = list(struct.iter_unpack('<QQq', data[rela['offset']:rela['offset'] + rela['size']]))

    def relocation_at(slot):
        matches = [dict(slot=offset, info=info, addend=addend)
                   for offset, info, addend in relocs if offset == slot]
        if len(matches) != 1 or matches[0]['info'] != 8:
            raise ValueError(f'expected one R_X86_64_RELATIVE relocation at {slot:#x}')
        return matches[0]

    slots = {hex(slot): relocation_at(slot) for slot in (0x64e0f70, 0x64e0f78)}
    if slots['0x64e0f70']['addend'] != 0x15ed960:
        raise ValueError('f64-to-time conversion slot target changed')
    if slots['0x64e0f78']['addend'] != 0x162a9a0:
        raise ValueError('time threshold constructor slot target changed')

    result_windows = {}
    for name, record in windows.items():
        insns = record['instructions']
        selected = anchors.get(name, {})
        result_windows[name] = {
            'start': record['start'], 'end': record['end'],
            'file_offset': record['file_offset'],
            'fde': record['fde'],
            'body_sha256': hashlib.sha256(record['body']).hexdigest(),
            'native_instruction_count': len(insns),
            'anchors': [dict(va=pc, bytes=insns[pc].bytes.hex(),
                             mnemonic=insns[pc].mnemonic, operands=insns[pc].op_str)
                        for pc in selected],
        }
    return {
        'target_sha256': SHA,
        'target_size': len(data),
        'source_commit': SOURCE_COMMIT,
        'question': 'Does the selected replay flat-map timer comparator consume tracker+0x88?',
        'claim_status': 'exact pointer-flow observation; timer-delay meaning and stored value remain inferred/unresolved',
        'windows': result_windows,
        'pointer_flow': [
            {'at': 0x5afa06a, 'observation': 'tracker+0x88 address is formed'},
            {'at': 0x5afa07f, 'observation': 'address is stored in callback-context word +0x18'},
            {'at': 0x5afa09d, 'observation': 'context base is passed to 0x4de0540 in RSI'},
            {'at': 0x4de0562, 'observation': 'selected no-overflow branch reaches flat-map call'},
            {'at': 0x4de05fa, 'observation': 'context pointer is preserved in RSI at call to 0x57f1690'},
            {'at': 0x57f169e, 'observation': 'flat-map walker saves the context pointer'},
            {'at': 0x57f16f7, 'observation': 'saved context is passed to 0x57d44d0 in RDI'},
            {'at': 0x57d450b, 'observation': 'callback loads context word +0x18 as a pointer'},
            {'at': 0x57d450f, 'observation': 'callback reads one 8-byte IEEE-754 value through that pointer'},
        ],
        'relocations': slots,
        'remaining_unknowns': [
            'who initializes or updates tracker+0x88 and its exact stored value',
            'the time unit or configuration meaning of the f64',
            'runtime branch reachability, concurrent mutation and full timer eligibility',
            'the separate tree/sentinel timer route and complete component gates',
        ],
        'captured_target_executed': False,
        'component_gate_changed': False,
    }


def self_test(data):
    _exact_image_data(data, "data")
    result = verify(data)
    if len(result['pointer_flow']) != 9:
        raise AssertionError('pointer-flow record count changed')
    for name, expected in FDE_SPECS.items():
        changed = bytearray(data)
        window = result['windows'][name]
        anchor_va = window['anchors'][0]['va']
        changed[window['file_offset'] + anchor_va - window['start']] ^= 1
        try:
            verify(changed, authenticate=False)
        except ValueError:
            continue
        raise AssertionError(f'{name} window mutation accepted')
    return result


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--self-test', action='store_true')
    args = parser.parse_args()
    data = TARGET.read_bytes()
    result = self_test(data) if args.self_test else verify(data)
    rendered = json.dumps(result, indent=2, sort_keys=True) + '\n'
    if args.write:
        PACKET.mkdir(parents=True, exist_ok=True)
        (PACKET / 'records.json').write_text(rendered, encoding='utf-8')
        for name, (start, end) in FDE_SPECS.items():
            raw = subprocess.check_output([
                'objdump', '-d', '-M', 'intel', f'--start-address={start:#x}',
                f'--stop-address={end:#x}', str(TARGET.relative_to(ROOT))], cwd=ROOT)
            (PACKET / f'{name}.asm').write_bytes(
                b'\n'.join(line.rstrip() for line in raw.splitlines()) + b'\n')
    elif (PACKET / 'records.json').read_text(encoding='utf-8') != rendered:
        raise ValueError('retained records differ from authenticated target')
    print(json.dumps({'target_sha256': SHA, 'windows': len(FDE_SPECS),
                      'fdes': len(result['windows']), 'relocations': len(result['relocations']),
                      'anchors': sum(len(v['anchors']) for v in result['windows'].values()),
                      'pointer_flow_steps': len(result['pointer_flow']),
                      'mutations_rejected': len(FDE_SPECS) if args.self_test else 0}))


if __name__ == '__main__':
    main()
