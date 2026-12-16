#!/usr/bin/env python3
"""Classify .text gaps that no .eh_frame FDE covers and find validated references into them.

Static only: GNU objdump decodes bytes of the authenticated captured binary; nothing is executed.
"""
import argparse
import bisect
import collections
import csv
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

from elf_index import sections
from fde_extents import fde_extents

ROOT = Path(__file__).resolve().parents[1]
SHT_RELA, SHT_NOBITS = 4, 8
SHF_WRITE, SHF_ALLOC = 1, 2
MAX_INSN = 15  # Longest x86-64 instruction in bytes.
RELOCATION_KINDS = {8: 'relative', 37: 'irelative'}  # R_X86_64_RELATIVE, R_X86_64_IRELATIVE
PREFIXES = {'data16', 'cs', 'ds'}
FILL_MNEMONICS = {'int3', 'nop', 'nopl', 'nopw'}
# Canonical NOP bodies after optional 0x66 prefixes and one optional 0x2e, longest first.
NOP_BODIES = [bytes.fromhex(h) for h in ('0f1f840000000000', '0f1f8000000000', '0f1f440000', '0f1f4000', '0f1f00', '90')]
INSN = re.compile(r'^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*(?:\t(.*))?$')
STREAM = re.compile(r'^\s*([0-9a-f]+):\t(.*)$')
# objdump prints `1030 <sym+0x10>` when a symbol is near and `0x1030` when the file has none.
BRANCH = re.compile(r'^(?:(?:bnd|notrack)\s+)?(call|jmp|j[a-z]{1,3}|loop[a-z]*|j[er]?cxz)\s+(?:0x)?([0-9a-f]+)(?:\s+<.*)?$')
RIP_TARGET = re.compile(r'\(%rip\).*#\s+(?:0x)?([0-9a-f]+)(?:\s+<.*)?$')
UNLISTED_ROLES = ('internal_jump', 'internal_pointer')
LIMITATIONS = ('An island is the non-fill bytes between int3 runs in one FDE gap, decoded by objdump from the '
               'gap start; it is not a validated function boundary. References are direct branches and '
               'RIP-relative operands from a linear objdump sweep of .text, each re-decoded from its containing '
               'FDE or gap, plus RELATIVE/IRELATIVE relocation addends and RIP-relative reads of those '
               'relocation slots. Computed, register-indirect and '
               'relative jump-table targets are not followed, so an unreferenced island is not proven dead. '
               'Only FDE-covered code and relocation slots can make an entry: island bytes may be data decoded '
               'as instructions, and a pointer to a non-endbr64 address may address data. No island is '
               'attributed to a library or component.')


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
    if type(BRANCH).__name__ != "Pattern":
        raise ValueError("branch must be an exact pattern")
    _exact_set(FILL_MNEMONICS, "fill mnemonics")
    _exact_pinned(FILL_MNEMONICS, "fill mnemonics")
    if type(INSN).__name__ != "Pattern":
        raise ValueError("insn must be an exact pattern")
    _exact_str(LIMITATIONS, "limitations")
    _exact_int(MAX_INSN, "max insn", 1 << 512, -(1 << 512))
    _exact_list(NOP_BODIES, "nop bodies")
    _exact_pinned(NOP_BODIES, "nop bodies")
    _exact_set(PREFIXES, "prefixes")
    _exact_pinned(PREFIXES, "prefixes")
    _exact_dict(RELOCATION_KINDS, "relocation kinds")
    _exact_pinned(RELOCATION_KINDS, "relocation kinds")
    if type(RIP_TARGET).__name__ != "Pattern":
        raise ValueError("rip target must be an exact pattern")
    _exact_path(ROOT, "root")
    _exact_int(SHF_ALLOC, "shf alloc", 1 << 512, -(1 << 512))
    _exact_int(SHF_WRITE, "shf write", 1 << 512, -(1 << 512))
    _exact_int(SHT_NOBITS, "sht nobits", 1 << 512, -(1 << 512))
    _exact_int(SHT_RELA, "sht rela", 1 << 512, -(1 << 512))
    if type(STREAM).__name__ != "Pattern":
        raise ValueError("stream must be an exact pattern")
    _exact_tuple(UNLISTED_ROLES, "unlisted roles")
    _exact_pinned(UNLISTED_ROLES, "unlisted roles")

def objdump_version(objdump):
    _exact_str(objdump, "objdump")
    return subprocess.check_output([objdump, '--version'], text=True).splitlines()[0]


def parse_instructions(text):
    """Parse `objdump -d -z --insn-width=15` lines into address, raw bytes and decoded text."""
    _exact_str(text, "text")
    rows = []
    for line in text.splitlines():
        match = INSN.match(line)
        if not match:
            continue
        if match.group(3) is None:
            raise ValueError(f'Wrapped or empty instruction line: {line!r}')
        rows.append({'va': int(match.group(1), 16), 'raw': bytes.fromhex(match.group(2)),
                     'text': ' '.join(match.group(3).split())})
    for previous, current in zip(rows, rows[1:]):
        if current['va'] != previous['va'] + len(previous['raw']):
            raise ValueError(f'Non-contiguous decode at {current["va"]:#x}')
    return rows


def decode(binary, start, end, objdump='objdump'):
    _exact_path_or_text(binary, "binary")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    _exact_str(objdump, "objdump")
    command = [objdump, '-d', '-z', '--insn-width=15', f'--start-address={start:#x}',
               f'--stop-address={end:#x}', str(binary)]
    rows = parse_instructions(subprocess.check_output(command, text=True))
    if not rows or rows[0]['va'] != start:
        raise ValueError(f'Decode does not start at {start:#x}')
    return rows


def is_fill(text):
    _exact_str(text, "text")
    words = text.split()
    while words and words[0] in PREFIXES:
        words.pop(0)
    return bool(words) and (words[0] in FILL_MNEMONICS or words == ['xchg', '%ax,%ax'])


def is_invalid(text):
    _exact_str(text, "text")
    return '(bad)' in text or text.startswith('.byte')


def fill_length(raw, pos):
    """Independent byte matcher: length of an int3 or canonical NOP at raw[pos], else 0."""
    _exact_image_data(raw, "raw")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    if raw[pos] == 0xcc:
        return 1
    cursor = pos
    while cursor < len(raw) and raw[cursor] == 0x66 and cursor - pos < 13:
        cursor += 1
    if cursor < len(raw) and raw[cursor] == 0x2e:
        cursor += 1
    for body in NOP_BODIES:
        if raw.startswith(body, cursor):
            return cursor + len(body) - pos
    return 0


def leading_fill(raw):
    _exact_image_data(raw, "raw")
    pos = 0
    while pos < len(raw):
        step = fill_length(raw, pos)
        if not step:
            break
        pos += step
    return pos


def classify(raw, start, rows):
    """Class one gap from its decode and split its non-fill bytes into int3-separated islands.

    `rows` may run past the gap (objdump truncates an instruction at --stop-address into `.byte`,
    so the caller decodes MAX_INSN bytes further). The gap end must then be an instruction start.
    The independent byte matcher must agree with objdump on where leading fill stops.
    """
    _exact_image_data(raw, "raw")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    end = start + len(raw)
    aligned = any(r['va'] == end for r in rows) or rows[-1]['va'] + len(rows[-1]['raw']) == end
    rows = [r for r in rows if r['va'] < end]
    code = [r for r in rows if not is_fill(r['text'])]
    result = {'start': start, 'end': end, 'leading_fill_bytes': (code[0]['va'] if code else end) - start,
              'fill_instruction_bytes': sum(len(r['raw']) for r in rows if is_fill(r['text'])),
              'decode_ends_at_gap_end': aligned}
    result['byte_matcher_agrees'] = leading_fill(raw) == result['leading_fill_bytes']
    starts = {r['va']: r['text'] for r in rows}
    islands, current = [], []
    for row in rows + [None]:
        if row is not None and row['text'] != 'int3':
            current.append(row)
            continue
        while current and is_fill(current[-1]['text']):
            current.pop()
        while current and is_fill(current[0]['text']):
            current.pop(0)
        if current:
            lower, upper = current[0]['va'], current[-1]['va'] + len(current[-1]['raw'])
            body = raw[lower - start:upper - start]
            islands.append({'start': lower, 'end': upper, 'gap_start': start, 'starts': starts,
                            'sha256': hashlib.sha256(body).hexdigest(), 'instructions': len(current),
                            'invalid_encodings': sum(is_invalid(r['text']) for r in current),
                            'zero_bytes_only': not body.strip(b'\0'),
                            'endbr64': [r['va'] for r in current if r['text'] == 'endbr64']})
        current = []
    if not islands:
        result['class'] = 'fill'
    elif all(i['zero_bytes_only'] for i in islands):
        result['class'] = 'zero_bytes'
    else:
        result['class'] = 'non_fill'
    result['islands'] = len(islands)
    return result, islands


def island_index(islands, target):
    if type(islands) not in (list, tuple):
        raise ValueError("islands must be an exact list or tuple")
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    index = bisect.bisect_right([i['start'] for i in islands], target) - 1
    return index if index >= 0 and target < islands[index]['end'] else None


def stream_references(lines, islands, slots=None):
    """Direct-branch and RIP-relative operands whose target lies inside an island.

    A RIP-relative operand that addresses a relocation slot in `slots` is a read of that pointer.
    """
    if type(lines) is bool or type(lines) is float or (isinstance(lines, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(lines) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("lines must be exact")
    if type(islands) not in (list, tuple):
        raise ValueError("islands must be an exact list or tuple")
    if slots is not None:
        _exact_dict(slots, "slots")
    slots = slots or {}
    lowers = [i['start'] for i in islands]
    found = []
    for line in lines:
        match = STREAM.match(line)
        if not match:
            continue
        text = ' '.join(match.group(2).split())
        branch = BRANCH.match(text)
        if branch:
            kind, target = ('call' if branch.group(1) == 'call' else 'jump'), int(branch.group(2), 16)
        else:
            rip = RIP_TARGET.search(text)
            if not rip:
                continue
            kind, target = 'rip', int(rip.group(1), 16)
            if target in slots:
                pointer = slots[target]
                found.append({'source': int(match.group(1), 16), 'target': pointer['target'], 'kind': 'slot_read',
                              'slot': target, 'text': text, 'island': pointer['island']})
                continue
        index = bisect.bisect_right(lowers, target) - 1
        if index >= 0 and target < islands[index]['end']:
            found.append({'source': int(match.group(1), 16), 'target': target, 'kind': kind, 'text': text,
                          'island': islands[index]['start']})
    return found


def relocation_references(data, secs, islands):
    """RELATIVE and IRELATIVE relocations whose addend lies inside an island."""
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    if type(islands) not in (list, tuple):
        raise ValueError("islands must be an exact list or tuple")
    found = []
    for section in secs:
        if section['type'] != SHT_RELA:
            continue
        if section['size'] % 24:
            raise ValueError(f'{section["name"]} size is not a multiple of 24')
        for pos in range(section['offset'], section['offset'] + section['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', data, pos)
            kind = RELOCATION_KINDS.get(info & 0xffffffff)
            index = None if kind is None else island_index(islands, addend)
            if index is not None:
                found.append({'source': slot, 'target': addend, 'kind': kind, 'text': section['name'],
                              'island': islands[index]['start']})
    return found


def container(secs, va):
    """The allocated, file-backed section holding `va`; NOBITS .tbss overlaps later addresses."""
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    for section in secs:
        if (section['type'] != SHT_NOBITS and section['flags'] & SHF_ALLOC
                and section['address'] <= va < section['address'] + section['size']):
            return section
    return None


def role(ref, island):
    """Entry: from FDE-covered code or a relocation slot, a branch or an endbr64-targeting pointer.

    Island bytes may be data decoded as instructions, so island sources never make an entry.
    """
    _exact_dict(ref, "ref")
    _exact_dict(island, "island")
    if not ref['validated']:
        return 'source_not_confirmed'
    if not ref['target_is_instruction_start']:
        return 'target_not_instruction_start'
    if ref['container'].startswith('island:'):
        if ref['container'] != f'island:{island["start"]:#x}' or ref['kind'] == 'slot_read':
            return 'from_other_island'
        return {'call': 'internal_call', 'jump': 'internal_jump'}.get(ref['kind'], 'internal_pointer')
    if ref['kind'] == 'slot_read':
        return 'slot_reader'
    if ref['kind'] in ('call', 'jump') or ref['target_is_endbr64']:
        return 'entry'
    return 'pointer_without_landing_pad'


def validate(binary, refs, ordered, islands, secs, objdump='objdump'):
    """Confirm each code source is the same instruction in a decode from its FDE or gap start."""
    _exact_path_or_text(binary, "binary")
    if type(refs) not in (list, tuple):
        raise ValueError("refs must be an exact list or tuple")
    if type(ordered) not in (list, tuple):
        raise ValueError("ordered must be an exact list or tuple")
    if type(islands) not in (list, tuple):
        raise ValueError("islands must be an exact list or tuple")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_str(objdump, "objdump")
    starts = [f['start'] for f in ordered]
    by_start = {i['start']: i for i in islands}
    decoded = {}
    for ref in refs:
        island = by_start[ref['island']]
        ref['target_is_instruction_start'] = ref['target'] in island['starts']
        ref['target_is_endbr64'] = island['starts'].get(ref['target']) == 'endbr64'
        if ref['kind'] in RELOCATION_KINDS.values():
            slot = container(secs, ref['source'])
            if slot is None or not slot['flags'] & SHF_WRITE:
                raise ValueError(f'Relocation slot {ref["source"]:#x} is not in a writable section')
            ref['container'], ref['validated'] = f'section:{slot["name"]}', True
        else:
            owner = island_index(islands, ref['source'])
            index = bisect.bisect_right(starts, ref['source']) - 1
            if owner is not None:
                ref['container'] = f'island:{islands[owner]["start"]:#x}'
                ref['validated'] = islands[owner]['starts'].get(ref['source']) == ref['text']
            elif index >= 0 and ref['source'] < ordered[index]['end']:
                fde = ordered[index]
                if fde['start'] not in decoded:
                    rows = decode(binary, fde['start'], fde['end'], objdump)
                    decoded[fde['start']] = {r['va']: r['text'] for r in rows}
                ref['container'] = f'fde:{fde["start"]:#x}'
                ref['validated'] = decoded[fde['start']].get(ref['source']) == ref['text']
            else:
                ref['container'], ref['validated'] = 'outside_fde_and_islands', False
        ref['role'] = role(ref, island)
    return refs


def analyze(binary, objdump='objdump'):
    _exact_path_or_text(binary, "binary")
    _exact_str(objdump, "objdump")
    _exact_tables()
    data = binary.read_bytes()
    secs = sections(data)
    fde_summary, ordered, gaps = fde_extents(data)
    by_name = {s['name']: s for s in secs}
    classes, islands = [], []
    for gap in gaps:
        if gap['int3_only']:
            continue
        section = by_name[gap['section']]
        offset = section['offset'] + gap['start'] - section['address']
        raw = data[offset:offset + gap['end'] - gap['start']]
        stop = min(gap['end'] + MAX_INSN, section['address'] + section['size'])
        result, found = classify(raw, gap['start'], decode(binary, gap['start'], stop, objdump))
        classes.append(result)
        islands += found
    pointers = relocation_references(data, secs, islands)
    command = [objdump, '-d', '-z', '--no-show-raw-insn', '-j', '.text', str(binary)]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as proc:
        refs = stream_references(proc.stdout, islands, {p['source']: p for p in pointers})
        if proc.wait() != 0:
            raise ValueError('Full .text disassembly failed')
    refs = validate(binary, refs + pointers, ordered, islands, secs, objdump)
    refs.sort(key=lambda r: (r['target'], r['source'], r['kind']))
    return data, fde_summary, classes, islands, refs


def island_row(island, refs):
    _exact_dict(island, "island")
    if type(refs) not in (list, tuple):
        raise ValueError("refs must be an exact list or tuple")
    mine = [r for r in refs if r['island'] == island['start']]
    entries = sorted({r['target'] for r in mine if r['role'] == 'entry'})
    pointers = sorted({r['target'] for r in mine if r['role'] == 'pointer_without_landing_pad'})
    if island['zero_bytes_only']:
        kind = 'zero_bytes'
    elif entries:
        kind = 'entered'
    elif pointers:
        kind = 'pointer_operand_only'
    else:
        kind = 'unreferenced'
    reached = set(entries) | {r['target'] for r in mine if r['role'] == 'internal_call'}
    return {'start_va': hex(island['start']), 'end_va': hex(island['end']), 'gap_va': hex(island['gap_start']),
            'bytes': island['end'] - island['start'], 'class': kind, 'sha256': island['sha256'],
            'instructions': island['instructions'], 'invalid_encodings': island['invalid_encodings'],
            'endbr64': len(island['endbr64']),
            'endbr64_not_entered': len([v for v in island['endbr64'] if v not in reached]),
            'entrypoints': [hex(v) for v in entries],
            'entrypoints_with_slot_reader': [hex(v) for v in sorted({r['target'] for r in mine
                                                                     if r['role'] == 'slot_reader'})],
            'pointer_targets_without_landing_pad': [hex(v) for v in pointers],
            'roles': dict(sorted(collections.Counter(r['role'] for r in mine).items()))}


def report(data, fde_summary, classes, islands, refs, version):
    _exact_image_data(data, "data")
    _exact_dict(fde_summary, "fde_summary")
    if type(classes) not in (list, tuple):
        raise ValueError("classes must be an exact list or tuple")
    if type(islands) not in (list, tuple):
        raise ValueError("islands must be an exact list or tuple")
    if type(refs) not in (list, tuple):
        raise ValueError("refs must be an exact list or tuple")
    _exact_str(version, "version")
    counts = collections.Counter()
    for item in classes:
        counts[f'{item["class"]}_gaps'] += 1
        counts[f'{item["class"]}_bytes'] += item['end'] - item['start']
    rows = [island_row(island, refs) for island in islands]
    return {'binary_sha256': hashlib.sha256(data).hexdigest(), 'objdump': version,
            'fde_other_bytes_gaps': fde_summary['same_section_gaps']['other_bytes_gaps'],
            'classified_gaps': len(classes), 'gap_classes': dict(sorted(counts.items())),
            'byte_matcher_disagreements': sum(not c['byte_matcher_agrees'] for c in classes),
            'gaps_whose_decode_overruns_the_gap': sum(not c['decode_ends_at_gap_end'] for c in classes),
            'island_classes': dict(sorted(collections.Counter(r['class'] for r in rows).items())),
            'reference_roles': dict(sorted(collections.Counter(f'{r["kind"]}:{r["role"]}' for r in refs).items())),
            'islands': rows, 'captured_binary_executed': False, 'limitations': LIMITATIONS}


def write(prefix, summary, classes, refs):
    _exact_path_or_text(prefix, "prefix")
    _exact_dict(summary, "summary")
    if type(classes) not in (list, tuple):
        raise ValueError("classes must be an exact list or tuple")
    if type(refs) not in (list, tuple):
        raise ValueError("refs must be an exact list or tuple")
    prefix.parent.mkdir(parents=True, exist_ok=True)
    with prefix.with_name(prefix.name + '-gap-classes.tsv').open('w', newline='') as handle:
        writer = csv.writer(handle, delimiter='\t', lineterminator='\n')
        writer.writerow(['gap_start_va', 'gap_end_va', 'size', 'class', 'islands', 'leading_fill_bytes',
                         'fill_instruction_bytes', 'byte_matcher_agrees', 'decode_ends_at_gap_end'])
        for c in classes:
            writer.writerow([hex(c['start']), hex(c['end']), c['end'] - c['start'], c['class'], c['islands'],
                             c['leading_fill_bytes'], c['fill_instruction_bytes'],
                             str(c['byte_matcher_agrees']).lower(), str(c['decode_ends_at_gap_end']).lower()])
    with prefix.with_name(prefix.name + '-gap-xrefs.tsv').open('w', newline='') as handle:
        writer = csv.writer(handle, delimiter='\t', lineterminator='\n')
        writer.writerow(['target_va', 'island_va', 'kind', 'role', 'source_va', 'source_container', 'validated',
                         'target_is_instruction_start', 'target_is_endbr64', 'source_instruction'])
        for r in refs:
            if r['role'] in UNLISTED_ROLES:
                continue  # Internal jumps and pointer operands are counted per island, not listed.
            text = re.sub(r' <[^>]*>', '', r['text'])  # Nearest-symbol annotations are not evidence.
            writer.writerow([hex(r['target']), hex(r['island']), r['kind'], r['role'], hex(r['source']),
                             r['container'], *(str(r[k]).lower() for k in
                                               ('validated', 'target_is_instruction_start', 'target_is_endbr64')),
                             text])
    prefix.with_name(prefix.name + '-gap-classes.json').write_text(json.dumps(summary, indent=2) + '\n')


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release', choices=['115'], default='115')
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'work/index')
    parser.add_argument('--objdump', default='objdump')
    args = parser.parse_args()
    from artifacts import check, manifest_item
    rel = f'artifacts/node/{args.release}/hl-node'
    item = manifest_item(ROOT, rel)
    check(ROOT / rel, item)
    data, fde_summary, classes, islands, refs = analyze(ROOT / rel, args.objdump)
    if len(classes) != fde_summary['same_section_gaps']['other_bytes_gaps']:
        raise ValueError('Classified gap count differs from the FDE decoder')
    summary = report(data, fde_summary, classes, islands, refs, objdump_version(args.objdump))
    write(args.output_dir / f'node-{args.release}', summary, classes, refs)
    print(json.dumps({k: v for k, v in summary.items() if k != 'islands'}, indent=2))


if __name__ == '__main__':
    main()
