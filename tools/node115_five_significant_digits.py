#!/usr/bin/env python3
"""Statically bind the #115 five-significant-digit truncation leaf.

The captured ELF is never executed. The leaf's bytes are decoded by a strict
table and evaluated by an exact interpreter for exactly that instruction subset.
"""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-five-significant-digits'
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x269d520, 0x269d69d
TEXT_START, TEXT_END, TEXT_OFFSET = 0x1419300, 0x63f0a00, 0x1418300
FDE, CIE = 0xd3f984, 0xca6ed8
BODY_HASH = '52ab6e2c5340311df8f90595108139623145a8bd04204779f2abdea5506d622f'
MASK = (1 << 64) - 1
CALL_SITES = (0x2dd3ea1, 0x2dd4e64)
# (call site, enclosing FDE start, end, FDE record VA, CIE VA)
CALLERS = ((0x2dd3ea1, 0x2dd34f0, 0x2dd3fa6, 0x11a63cc, 0x103d604),
           (0x2dd4e64, 0x2dd4530, 0x2dd4f02, 0xd95210, 0xca6ed8))
# Bytes immediately around each call: `mov rdi,r15` before, `mov r15,rax` after.
CALL_BEFORE, CALL_AFTER = bytes.fromhex('4c89ff'), bytes.fromhex('4989c7')

# Every encoding in the body. Longer prefixes are tried first. Fields:
# name, destination, source, immediate size, immediate kind.
ENCODINGS = {
    '4889f8': ('mov', 'rax', 'rdi', 0, None),
    '4889c2': ('mov', 'rdx', 'rax', 0, None),
    'b9': ('mov', 'rcx', 'imm', 4, 'zx32'),
    '48c7c0': ('mov', 'rax', 'imm', 4, 'sx32'),
    '48ba': ('mov', 'rdx', 'imm', 8, 'u64'),
    '48b9': ('mov', 'rcx', 'imm', 8, 'u64'),
    '48be': ('mov', 'rsi', 'imm', 8, 'u64'),
    '4881ff': ('cmp', 'rdi', 'imm', 4, 'sx32'),
    '483d': ('cmp', 'rax', 'imm', 4, 'sx32'),
    '4881fa': ('cmp', 'rdx', 'imm', 4, 'sx32'),
    '4839d0': ('cmp', 'rax', 'rdx', 0, None),
    '4839c8': ('cmp', 'rax', 'rcx', 0, None),
    '4839f0': ('cmp', 'rax', 'rsi', 0, None),
    '48c1ea': ('shr', 'rdx', 'imm', 1, 'u8'),
    '480f42ca': ('cmovb', 'rcx', 'rdx', 0, None),
    '48ffc1': ('inc', 'rcx', None, 0, None),
    '4809ca': ('or', 'rdx', 'rcx', 0, None),
    '31d2': ('xor32', 'rdx', 'rdx', 0, None),
    '48f7f1': ('div', 'rcx', None, 0, None),
    'f7f1': ('div32', 'rcx', None, 0, None),
    '48f7e1': ('mul', 'rcx', None, 0, None),
    '0f82': ('jb', None, None, 4, 'rel32'),
    '0f86': ('jbe', None, None, 4, 'rel32'),
    '72': ('jb', None, None, 1, 'rel8'),
    '76': ('jbe', None, None, 1, 'rel8'),
    '74': ('je', None, None, 1, 'rel8'),
    '70': ('jo', None, None, 1, 'rel8'),
    '71': ('jno', None, None, 1, 'rel8'),
    'eb': ('jmp', None, None, 1, 'rel8'),
    'c3': ('ret', None, None, 0, None),
}
PREFIXES = sorted(ENCODINGS, key=len, reverse=True)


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
        if not -(1 << 63) <= value <= (1 << 64):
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



def _exact_tables():
    _exact_str(BODY_HASH, "body hash")
    _exact_tuple(CALLERS, "callers")
    _exact_pinned(CALLERS, "callers")
    _exact_bytes(CALL_AFTER, "call after")
    _exact_bytes(CALL_BEFORE, "call before")
    _exact_tuple(CALL_SITES, "call sites")
    _exact_pinned(CALL_SITES, "call sites")
    _exact_int(CIE, "cie", 1 << 64, -(1 << 63))
    _exact_str(DIGEST, "digest")
    _exact_dict(ENCODINGS, "encodings")
    _exact_pinned(ENCODINGS, "encodings")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_int(FDE, "fde", 1 << 64, -(1 << 63))
    _exact_int(MASK, "mask", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_list(PREFIXES, "prefixes")
    _exact_pinned(PREFIXES, "prefixes")
    _exact_path(ROOT, "root")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_int(TEXT_END, "text end", 1 << 64, -(1 << 63))
    _exact_int(TEXT_OFFSET, "text offset", 1 << 64, -(1 << 63))
    _exact_int(TEXT_START, "text start", 1 << 64, -(1 << 63))

def immediate(raw, kind):
    _exact_image_data(raw, "raw")
    if kind is not None:
        _exact_str(kind, "kind")
    _exact_tables()
    if kind == 'zx32' or kind == 'u8' or kind == 'u64':
        return int.from_bytes(raw, 'little')
    if kind == 'sx32':
        return int.from_bytes(raw, 'little', signed=True) & MASK
    return int.from_bytes(raw, 'little', signed=True)


def decode(body, base=START):
    _exact_image_data(body, "body")
    _exact_int(base, "base", 1 << 128, -(1 << 128))
    _exact_tables()
    rows, pos = [], 0
    while pos < len(body):
        for prefix in PREFIXES:
            p = bytes.fromhex(prefix)
            if body[pos:pos + len(p)] == p:
                break
        else:
            raise ValueError(f'unrecognized instruction at {base + pos:#x}')
        name, dst, src, size, kind = ENCODINGS[prefix]
        end = pos + len(p) + size
        if end > len(body):
            raise ValueError('truncated instruction')
        row = {'va': base + pos, 'bytes': body[pos:end].hex(), 'op': name}
        if dst:
            row['dst'] = dst
        if src:
            row['src'] = src
        if size:
            value = immediate(body[pos + len(p):end], kind)
            if kind.startswith('rel'):
                row['target'] = base + end + value
            else:
                row['immediate'] = value
        rows.append(row)
        pos = end
    if rows[-1]['op'] != 'ret':
        raise ValueError('body does not end in ret')
    for row in rows:
        if 'target' in row and not START <= row['target'] < END:
            raise ValueError('branch leaves the leaf')
    if {r['va'] for r in rows if 'target' in r} and not {r['target'] for r in rows if 'target' in r} <= {r['va'] for r in rows}:
        raise ValueError('branch target is not an instruction boundary')
    return rows


def run(rows, x):
    """Evaluate the decoded leaf for RDI=x.

    Registers carry a value and a tag: ('x', k) when the value is x >> k, else
    None. Returns (rax, path, compares, rcx, rcx tag). Each executed compare is
    recorded as (va, c, k): the unsigned compare of x >> k with constant c, so
    the following jb tests x < c << k and jbe tests x < (c + 1) << k.
    """
    _exact_list(rows, "rows")
    for row in rows:
        _exact_dict(row, "row row")
        _exact_value(row, "row row")
    _exact_int(x, "x", 1 << 128, -(1 << 128))
    _exact_tables()
    if type(x) is not int:
        raise ValueError('x is not an integer')
    x &= MASK  # rdi is a qword: bits above 64 never participate
    at = {r['va']: i for i, r in enumerate(rows)}
    val = {'rax': 0, 'rcx': 0, 'rdx': 0, 'rsi': 0, 'rdi': x}
    tag = {'rax': None, 'rcx': None, 'rdx': None, 'rsi': None, 'rdi': ('x', 0)}
    cf = zf = of = False
    path, compares, i, steps = [], [], 0, 0
    while True:
        steps += 1
        if steps > 1000:
            raise ValueError('step limit')
        r = rows[i]
        op, nxt = r['op'], i + 1
        if op == 'mov':
            if r['src'] == 'imm':
                val[r['dst']], tag[r['dst']] = r['immediate'], None
            else:
                val[r['dst']], tag[r['dst']] = val[r['src']], tag[r['src']]
        elif op == 'cmp':
            a = val[r['dst']]
            b = r['immediate'] if r['src'] == 'imm' else val[r['src']]
            btag = None if r['src'] == 'imm' else tag[r['src']]
            if tag[r['dst']] is None or tag[r['dst']][0] != 'x' or btag is not None:
                raise ValueError('compare is not x>>k against a constant')
            cf, zf, of = a < b, a == b, False
            compares.append((r['va'], b, tag[r['dst']][1]))
        elif op == 'shr':
            k = r['immediate']
            val['rdx'] >>= k
            t = tag['rdx']
            tag['rdx'] = ('x', t[1] + k) if t and t[0] == 'x' else ('opaque', None)
            zf = val['rdx'] == 0
        elif op == 'cmovb':
            if cf:
                val['rcx'], tag['rcx'] = val['rdx'], tag['rdx']
        elif op == 'inc':
            val['rcx'] = (val['rcx'] + 1) & MASK
            zf = val['rcx'] == 0
        elif op == 'or':
            val['rdx'] |= val['rcx']
            tag['rdx'] = ('opaque', None)
            zf, cf, of = val['rdx'] == 0, False, False
        elif op == 'xor32':
            val['rdx'], tag['rdx'] = 0, None
            zf, cf, of = True, False, False
        elif op == 'div':
            if val['rdx'] >= val['rcx']:
                raise ValueError('divide fault')
            n = (val['rdx'] << 64) | val['rax']
            val['rax'], val['rdx'] = n // val['rcx'], n % val['rcx']
            tag['rax'] = tag['rdx'] = ('opaque', None)
        elif op == 'div32':
            d = val['rcx'] & 0xffffffff
            if (val['rdx'] & 0xffffffff) >= d:
                raise ValueError('divide fault')
            n = ((val['rdx'] & 0xffffffff) << 32) | (val['rax'] & 0xffffffff)
            val['rax'], val['rdx'] = n // d, n % d
            tag['rax'] = tag['rdx'] = ('opaque', None)
        elif op == 'mul':
            p = val['rax'] * val['rcx']
            val['rax'], val['rdx'] = p & MASK, p >> 64
            cf = of = val['rdx'] != 0
            tag['rax'] = tag['rdx'] = ('opaque', None)
        elif op == 'ret':
            return val['rax'], tuple(path), compares, val['rcx'], tag['rcx']
        else:
            taken = {'jb': cf, 'jbe': cf or zf, 'je': zf, 'jo': of,
                     'jno': not of, 'jmp': True}[op]
            if op != 'jmp':
                path.append((r['va'], taken))
            if taken:
                nxt = at[r['target']]
        i = nxt


def significant5(x):
    _exact_int(x, "x", 1 << 128, -(1 << 128))
    _exact_tables()
    if type(x) is not int:
        raise ValueError('x is not an integer')
    x &= MASK
    s = 10 ** max(0, len(str(x)) - 5)
    return s, x // s * s


def certificate(rows):
    """Prove `rax == x // s * s` with `s = 10**max(0, digits(x) - 5)` for all x.

    Each executed compare tests `x < t` for a constant t, so it is monotone in x.
    Refining the partition by every threshold seen, plus 2**32 (the tail's
    32-bit fast path) and every power of ten (digit classes), reaches a fixed
    point where both ends of every cell take the same path. On one path every
    branch predicate is constant, rcx is a constant scale, and the tail returns
    floor(x / rcx) * rcx; `jo` is never taken because that product is at most x.
    """
    _exact_list(rows, "rows")
    for row in rows:
        _exact_dict(row, "row row")
        _exact_value(row, "row row")
    _exact_tables()
    cuts = {0, 1 << 32, 1 << 64} | {10 ** k for k in range(20)}
    seen = {}
    while True:
        edges = sorted(cuts)
        new = set()
        for lo, hi in zip(edges, edges[1:]):
            for x in (lo, hi - 1):
                _, _, compares, _, _ = run(rows, x)
                for va, c, k in compares:
                    if seen.setdefault(va, (c, k)) != (c, k):
                        raise ValueError('compare operand is not constant')
                    for t in (c << k, (c + 1) << k):
                        if 0 < t < 1 << 64 and t not in cuts:
                            new.add(t)
        if not new:
            break
        cuts |= new
    if {r['va'] for r in rows if r['op'] == 'cmp'} != set(seen):
        raise ValueError('a compare was never reached')
    edges = sorted(cuts)
    cells = []
    for lo, hi in zip(edges, edges[1:]):
        a, b = run(rows, lo), run(rows, hi - 1)
        if a[1] != b[1] or a[3] != b[3] or a[4] is not None:
            raise ValueError('cell is not on one constant-scale path')
        if len(str(lo)) != len(str(hi - 1)):
            raise ValueError('cell straddles a digit class')
        for x, res in ((lo, a), (hi - 1, b)):
            s, want = significant5(x)
            if res[0] != want or res[3] != s or any(v == 0x269d689 and t for v, t in res[1]):
                raise ValueError('closed form mismatch')
        cells.append({'start': lo, 'end': hi, 'scale': a[3]})
    return {'compares': [{'va': va, 'constant': c, 'shift': k} for va, (c, k) in sorted(seen.items())],
            'cells': cells}


def frame(fde, cie):
    _exact_image_data(fde, "fde")
    _exact_image_data(cie, "cie")
    _exact_tables()
    if cie != bytes.fromhex('1400000000000000017a5200017810011b0c070890010000'):
        raise ValueError('unexpected CIE')
    if len(fde) != 20:
        raise ValueError('bad FDE length')
    length, delta, rel, size = struct.unpack_from('<IIiI', fde)
    if (length, FDE + 4 - delta, FDE + 8 + rel, size, fde[16:]) != (16, CIE, START, END - START, b'\0' * 4):
        raise ValueError('unexpected FDE')
    return {'fde_va': FDE, 'fde_file_offset': FDE, 'fde_bytes': fde.hex(),
            'cie_va': CIE, 'cie_file_offset': CIE, 'cie_bytes': cie.hex(),
            'cie_augmentation': 'zR', 'lsda': None}


def direct_target(site, data):
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_image_data(data)
    _exact_tables()
    if len(data) != 5 or data[0] not in (0xe8, 0xe9):
        raise ValueError('not a rel32 direct call or jump')
    return site + 5 + struct.unpack_from('<i', data, 1)[0]


def check_reference(site, data):
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_image_data(data)
    _exact_tables()
    if direct_target(site, data) != START:
        raise ValueError('unexpected direct-reference target')


def scan(data):
    _exact_image_data(data)
    _exact_tables()
    # Every byte, not just presumed instruction boundaries.
    hits = []
    lo, hi = TEXT_OFFSET, TEXT_OFFSET + TEXT_END - TEXT_START
    for op in (b'\xe8', b'\xe9'):
        pos = lo
        while True:
            pos = data.find(op, pos, hi - 4)
            if pos < 0:
                break
            site = TEXT_START + pos - TEXT_OFFSET
            raw = bytes(data[pos:pos + 5])
            if direct_target(site, raw) == START:
                check_reference(site, raw)
                hits.append({'site': site, 'opcode': op.hex(), 'bytes': raw.hex(), 'target': START})
            pos += 1
    hits.sort(key=lambda h: h['site'])
    if [(h['site'], h['opcode']) for h in hits] != [(s, 'e8') for s in CALL_SITES]:
        raise ValueError('unexpected direct-reference census')
    return hits


def caller_context(data):
    _exact_image_data(data)
    _exact_tables()
    out = []
    for site, lo, hi, fde_va, cie_va in CALLERS:
        raw = bytes(data[fde_va:fde_va + 16])
        length, delta, rel, size = struct.unpack_from('<IIiI', raw)
        if (fde_va + 4 - delta, fde_va + 8 + rel, size) != (cie_va, lo, hi - lo):
            raise ValueError('invalid caller FDE geometry')
        off = site - 0x1000
        if bytes(data[off - 3:off]) != CALL_BEFORE or bytes(data[off + 5:off + 8]) != CALL_AFTER:
            raise ValueError('unexpected caller context')
        out.append({'site': site, 'fde_start': lo, 'fde_end': hi, 'fde_va': fde_va,
                    'cie_va': cie_va, 'before_hex': CALL_BEFORE.hex(), 'after_hex': CALL_AFTER.hex()})
    return out


def checked_records(data):
    _exact_image_data(data)
    _exact_tables()
    if len(data) != 105896032 or hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError('node #115 size or digest mismatch')
    if bytes(data[:16]) != bytes.fromhex('7f454c46020101000000000000000000'):
        raise ValueError('unsupported ELF')
    shoff = struct.unpack_from('<Q', data, 40)[0]
    entsize, count, names_index = struct.unpack_from('<HHH', data, 58)
    if entsize != 64 or names_index >= count or shoff + count * entsize > len(data):
        raise ValueError('invalid section table')
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]
    names = headers[names_index]
    strings = bytes(data[names[4]:names[4] + names[5]])
    found = {}
    for h in headers:
        end = strings.find(b'\0', h[0])
        if h[0] >= len(strings) or end < 0:
            raise ValueError('bad section name')
        name = strings[h[0]:end]
        if name in (b'.text', b'.eh_frame'):
            if name in found:
                raise ValueError('duplicate section')
            found[name] = h
    text, eh = found[b'.text'], found[b'.eh_frame']
    if (text[2], text[3], text[4], text[5]) != (6, TEXT_START, TEXT_OFFSET, TEXT_END - TEXT_START):
        raise ValueError('unexpected text geometry')
    if (eh[3], eh[4], eh[5]) != (CIE, CIE, 0x77137c):
        raise ValueError('unexpected frame geometry')
    raw = bytes(data[START - 0x1000:END - 0x1000])
    if hashlib.sha256(raw).hexdigest() != BODY_HASH:
        raise ValueError('body mismatch')
    rows = decode(raw)
    cert = certificate(rows)
    pad = bytes(data[END - 0x1000:END - 0x1000 + 3])
    if pad != b'\xcc' * 3:
        raise ValueError('unexpected trailing padding')
    return {'target': {'sha256': DIGEST, 'size': len(data)},
            'function': {'start': START, 'end': END, 'size': len(raw), 'file_offset': START - 0x1000,
                         'body_sha256': BODY_HASH, 'body_hex': raw.hex(), 'padding_hex': pad.hex(),
                         'instructions': rows, 'frame': frame(bytes(data[FDE:FDE + 20]), bytes(data[CIE:CIE + 24])),
                         'callees': [], 'memory_accesses': []},
            'closed_form': {'statement': 'rax = (x // s) * s, s = 10**max(0, digits(x) - 5), x = rdi as u64',
                            'method': 'monotone-threshold partition; both ends of every cell evaluated',
                            **cert},
            'direct_references': scan(data),
            'direct_reference_scan': {'start': TEXT_START, 'end': TEXT_END, 'method': 'every-byte e8/e9 rel32'},
            'caller_context': {'sites': caller_context(data),
                               'qualification': 'call-adjacent bytes only; enclosing function behavior unbound'}}


def generate(binary, out):
    _exact_path(binary, "binary")
    _exact_path(out, "out")
    _exact_tables()
    with binary.open('rb') as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        record = checked_records(data)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'records.json').write_text(json.dumps(record, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    for name in ('README.md', 'verify.py'):
        (out / name).write_bytes((PACKET / name).read_bytes())
    names = ('README.md', 'records.json', 'verify.py')
    (out / 'MANIFEST.sha256').write_text(''.join(hashlib.sha256((out / n).read_bytes()).hexdigest() + '  ' + n + '\n' for n in names), encoding='ascii')


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=TARGET)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    generate(args.binary, args.out)


if __name__ == '__main__':
    main()
