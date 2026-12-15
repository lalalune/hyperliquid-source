#!/usr/bin/env python3
"""Static verifier for packet RE-001-node115-lu-opt-groups56-60-leaves.

Byte reads only; never executes the node binary. Exit 0 iff every check
passes. Failure propagation uses `ok = check(...) and ok` (never the
`ok = fail(...) or ok` form, which cannot propagate a failure).
"""
import glob as _glob
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

SLUG = 'RE-001-node115-lu-opt-groups56-60-leaves'
BIN_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BIN_SIZE = 105896032
TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300

LEAVES = [
    # name, node, start, end, kind, value_slot
    ('prof_leak', 0x64deba0, 0x6374170, 0x63741f6, 'byte', 0x6713603),
    ('prof_leak_error', 0x64debc8, 0x6374200, 0x6374286, 'byte', 0x6713602),
    ('prof_accum', 0x64debf0, 0x6373da0, 0x6373e26, 'byte', 0x6713601),
    ('prof_recent_alloc_max', 0x64dec18, 0x6374290, 0x63744a7, 'u64', 0x6715910),
    ('prof_stats', 0x64dec40, 0x63744b0, 0x6374536, 'byte', 0x6717690),
]

SKIP_KEYS = ('census', 'cited', 'survey', 'callers', 'largest_caller_fde')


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
    _exact_str(BIN_SHA256, "bin sha256")
    _exact_int(BIN_SIZE, "bin size", 1 << 64, -(1 << 63))
    _exact_list(LEAVES, "leaves")
    _exact_pinned(LEAVES, "leaves")
    _exact_tuple(SKIP_KEYS, "skip keys")
    _exact_pinned(SKIP_KEYS, "skip keys")
    _exact_str(SLUG, "slug")
    _exact_int(TEXT_OFF, "text off", 1 << 64, -(1 << 63))
    _exact_int(TEXT_VA, "text va", 1 << 64, -(1 << 63))

def find_root(start):
    _exact_str(start, "start")
    cur = os.path.abspath(start)
    while True:
        if os.path.exists(os.path.join(cur, 'artifacts', 'node', '115', 'hl-node')):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        cur = parent


def main():
    _exact_tables()
    tool_dir = os.path.dirname(os.path.abspath(__file__))
    root = os.environ.get('HL273_ROOT') or find_root(tool_dir)
    if root is None:
        print('FAIL: repo root not found')
        return 1
    bin_path = os.environ.get('HL273_BIN') or os.path.join(
        root, 'artifacts', 'node', '115', 'hl-node')
    packet = os.path.join(root, 'research', 'work-items', SLUG)
    data = open(bin_path, 'rb').read()
    npass = 0
    nfail = 0

    def check(cond, msg):
        nonlocal npass, nfail
        if cond:
            npass += 1
        else:
            nfail += 1
            print('FAIL:', msg)
        return cond

    ok = True
    # 1. binary identity
    ok = check(hashlib.sha256(data).hexdigest() == BIN_SHA256,
               'binary sha256') and ok
    ok = check(len(data) == BIN_SIZE, 'binary size') and ok

    # 2. records.json shape and values (all computed programmatically)
    rec = json.load(open(os.path.join(packet, 'records.json')))
    by_name = {}
    for e in rec.get('exhibits', []):
        by_name[e['name']] = e
    ok = check(len(by_name) == 5, 'records exhibit count') and ok
    tot_b = 0
    tot_s = 0
    for name, node, s, e, kind, slot in LEAVES:
        ex = by_name.get(name)
        ok = check(ex is not None, f'records has {name}') and ok
        if ex is None:
            continue
        rng = ex['range']
        rs, re_ = (int(rng[0], 16), int(rng[1], 16)) if isinstance(rng, list) \
            else tuple(int(x, 16) for x in rng.split('..'))
        ok = check(rs == s and re_ == e, f'{name} range') and ok
        ok = check(ex['bytes'] == e - s, f'{name} bytes') and ok
        ok = check(ex['start_dec'] == s and ex['end_dec'] == e,
                   f'{name} decimal range') and ok
        ok = check(ex['node'] == hex(node), f'{name} node') and ok
        ok = check(ex['value_kind'] == kind, f'{name} kind') and ok
        ok = check(ex['value_slot'] == hex(slot), f'{name} slot') and ok
        tot_b += ex['bytes']
        tot_s += ex['strict']
    ok = check(rec['totals']['bytes'] == tot_b == 1071, 'total bytes') and ok
    ok = check(rec['totals']['strict'] == tot_s == 291, 'total strict') and ok
    ok = check(rec['leaves_remaining_after'] == 111, 'leaves remaining') and ok

    # 3. .rela.dyn: node+0x08 name addend and node+0x20 handler addend
    rela = {}
    out = subprocess.run(['readelf', '-r', bin_path],
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] == 'R_X86_64_RELATIVE':
            rela[int(parts[0], 16)] = int(parts[3], 16)

    def name_at(va):
        end = data.index(b'\0', va)
        return data[va:end].decode()

    for name, node, s, e, kind, slot in LEAVES:
        ok = check(rela.get(node + 0x08) is not None,
                   f'{name} name rela present') and ok
        if rela.get(node + 0x08) is not None:
            ok = check(name_at(rela[node + 0x08]) == name,
                       f'{name} name resolves') and ok
        ok = check(rela.get(node + 0x20) == s,
                   f'{name} handler slot resolves') and ok

    # 4. .eh_frame FDE bounds (pcrel sdata4, fixed 4-byte range fields)
    sout = subprocess.run(['readelf', '-S', bin_path],
                          capture_output=True, text=True).stdout
    m = re.search(r'\.eh_frame\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)',
                  sout)
    eh_addr, eh_off, eh_size = (int(m.group(1), 16), int(m.group(2), 16),
                                int(m.group(3), 16))
    fdes = {}
    pos = eh_off
    end = eh_off + eh_size
    while pos < end:
        if pos + 8 > end:
            break
        length = struct.unpack_from('<I', data, pos)[0]
        if length == 0 or length == 0xffffffff:
            break
        cie_id = struct.unpack_from('<I', data, pos + 4)[0]
        if cie_id != 0:
            field_addr = eh_addr + (pos + 8 - eh_off)
            init = struct.unpack_from('<i', data, pos + 8)[0]
            start = field_addr + init
            rng = struct.unpack_from('<I', data, pos + 12)[0]
            fdes[start] = start + rng
        pos += 4 + length
    for name, node, s, e, kind, slot in LEAVES:
        ok = check(fdes.get(s) == e, f'{name} eh_frame FDE bounds') and ok
    # correction cross-check: the FDE packet #272 called a non-opt function
    # in its gap note is exactly group 58's handler, now claimed here.
    ok = check(fdes.get(0x6373da0) == 0x6373e26,
               'gap FDE 0x6373da0 is prof_accum handler') and ok

    # 5. exhibits: bytes, objdump regeneration, strict recount, structure
    def instr_lines(path):
        res = []
        for line in open(path, errors='replace'):
            mm = re.match(r'^\s*[0-9a-f]+:\t[0-9a-f ]+\t([a-z]\S*)', line)
            if mm:
                res.append(line.strip())
        return res

    text = data[TEXT_OFF:TEXT_OFF + 0x4fd7700]
    for name, node, s, e, kind, slot in LEAVES:
        raw = open(os.path.join(packet, f'{name}.hex'), 'rb').read()
        ok = check(raw == data[s - 0x1000:s - 0x1000 + (e - s)],
                   f'{name} hex bytes') and ok
        regen = subprocess.run(
            ['objdump', '-d', '--start-address', hex(s),
             '--stop-address', hex(e), bin_path],
            capture_output=True, text=True).stdout
        stored = open(os.path.join(packet, f'{name}.objdump.txt'),
                      errors='replace').read()
        regen_ins = [l.strip() for l in regen.splitlines()
                     if re.match(r'^\s*[0-9a-f]+:\t', l)]
        stored_ins = [l.strip() for l in stored.splitlines()
                      if re.match(r'^\s*[0-9a-f]+:\t', l)]
        ok = check(regen_ins == stored_ins, f'{name} objdump regen') and ok
        strict = sum(1 for l in stored.splitlines()
                     if re.match(r'^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]', l))
        ok = check(strict == by_name[name]['strict'],
                   f'{name} strict recount') and ok
        # structure: exactly 1 ret, exactly 1 call to __stack_chk_fail,
        # all jump targets inside the FDE
        mnems = []
        for l in stored.splitlines():
            mm = re.match(r'^\s*([0-9a-f]+):\t[0-9a-f ]+\t(\S+)', l)
            if mm:
                mnems.append((int(mm.group(1), 16), mm.group(2), l))
        ok = check(sum(1 for _, mn, _ in mnems if mn == 'ret') == 1,
                   f'{name} single ret') and ok
        calls = [l for _, mn, l in mnems if mn == 'call']
        ok = check(len(calls) == 1 and '__stack_chk_fail' in calls[0],
                   f'{name} only stack_chk_fail call') and ok
        bad = []
        for addr, mn, l in mnems:
            if mn in ('jmp', 'je', 'jne', 'jb', 'jae', 'ja', 'jbe', 'jl',
                      'jge', 'jle', 'jg', 'js', 'jns'):
                tm = re.search(r'\b(637[0-9a-f]{4})\b', l)
                if tm and not (s <= int(tm.group(1), 16) < e):
                    bad.append(l.strip())
        ok = check(not bad, f'{name} jumps contained') and ok
        # value-load triple: rip-relative lea whose comment target is slot
        lea_targets = re.findall(
            r'lea\s+0x[0-9a-f]+\(%rip\),%\w+\s+#\s*([0-9a-f]+)', stored)
        ok = check(hex(slot) in lea_targets or
                   format(slot, 'x') in lea_targets,
                   f'{name} value lea target') and ok
        if kind == 'byte':
            ok = check('cmp    $0x1,' in stored or 'cmp $0x1,' in stored,
                       f'{name} byte size compare') and ok
        else:
            ok = check('cmp    $0x8,' in stored or 'cmp $0x8,' in stored,
                       f'{name} u64 size compare') and ok
        # whole-.text raw E8 census: 0 direct rel32 entries to handler
        hits = 0
        i = 0
        while True:
            i = text.find(b'\xe8', i)
            if i < 0:
                break
            if i + 5 <= len(text):
                rel = struct.unpack_from('<i', text, i + 1)[0]
                if TEXT_VA + i + 5 + rel == s:
                    hits += 1
            i += 1
        ok = check(hits == 0, f'{name} E8 census zero') and ok

    # 6. disjointness: range-only collector, cited/census excluded,
    # deduplicated by real packet slug
    def collect(obj, out):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in SKIP_KEYS or k == 'fde':
                    continue
                if k in ('exhibits', 'windows'):
                    items = v if isinstance(v, list) else (
                        v.values() if isinstance(v, dict) else [])
                    for it in items:
                        if isinstance(it, dict):
                            if 'range' in it:
                                r = it['range']
                                out.append(
                                    (int(r[0], 16), int(r[1], 16))
                                    if isinstance(r, list) else tuple(
                                        int(x, 16) for x in r.split('..')))
                            elif 'start' in it and 'end' in it:
                                out.append((int(it['start'], 16),
                                            int(it['end'], 16)))
                else:
                    collect(v, out)
        elif isinstance(obj, list):
            for v in obj:
                collect(v, out)

    roots = os.environ.get('HL273_PRIOR_ROOTS')
    if roots:
        roots = roots.split(os.pathsep)
    else:
        roots = _glob.glob(os.path.join(root, 'research', 'work-items')) + \
            _glob.glob('/home/hatch/workspace/hl-wt-calls*/research/work-items')
    seen_slugs = set()
    priors = []
    for rdir in roots:
        for rec_path in _glob.glob(os.path.join(rdir, '*', 'records.json')):
            slug = os.path.basename(os.path.dirname(rec_path))
            if slug == SLUG or slug in seen_slugs:
                continue
            seen_slugs.add(slug)
            try:
                collect(json.load(open(rec_path)), priors)
            except Exception:
                pass
    mine = [(s, e) for _, _, s, e, _, _ in LEAVES]
    for a, b in mine:
        for p, q in priors:
            ok = check(not (a < q and p < b),
                       f'disjoint vs prior {hex(p)}..{hex(q)}') and ok
    for i in range(len(mine)):
        for j in range(i + 1, len(mine)):
            a, b = mine[i]
            p, q = mine[j]
            ok = check(not (a < q and p < b), 'pairwise disjoint') and ok
    # explicit anchors (also covered by the general check)
    for anchor in [(0x63b8820, 0x63b8d85), (0x63ec890, 0x63ec8a3),
                   (0x63d9700, 0x63d987b), (0x63721c0, 0x6372246),
                   (0x63737c0, 0x6373846), (0x6373850, 0x6373a5a),
                   (0x6373a60, 0x6373ae6), (0x6373b80, 0x6373d97)]:
        for a, b in mine:
            ok = check(not (a < anchor[1] and anchor[0] < b),
                       f'disjoint vs anchor {hex(anchor[0])}') and ok

    # 7. MANIFEST hashes
    man = open(os.path.join(packet, 'MANIFEST.sha256')).read().splitlines()
    nman = 0
    for line in man:
        line = line.strip()
        if not line:
            continue
        h, path = line.split(None, 1)
        full = os.path.normpath(os.path.join(packet, path))
        ok = check(os.path.exists(full), f'MANIFEST path exists {path}') \
            and ok
        if os.path.exists(full):
            ok = check(hashlib.sha256(open(full, 'rb').read()).hexdigest() == h,
                       f'MANIFEST hash {path}') and ok
            nman += 1
    ok = check(nman == 15, 'MANIFEST entry count') and ok

    print(f'VERIFIER {"OK" if ok else "FAIL"}: {npass} PASS, {nfail} FAIL'
          f' ({len(seen_slugs)} prior dirs scanned)')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
