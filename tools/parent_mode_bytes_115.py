#!/usr/bin/env python3
"""Bind the node #115 parent mode byte +0x248 / +0x249 writers (76th stage).

Continues the startup-check flag packet (open #6074). That packet traced the
startup future's bytes +0x0 / +0x1 back to parent byte +0x248 and the byte
after it. This tool binds:

1. every write to parent +0x248 / +0x249 in the two parents 0x2ae41e0 and
   0x2cde430: two byte stores per parent (2 on the tag-2 path, 1 on the
   tag-3 path), no byte or word store to +0x249, and four 16-byte stores per
   parent that copy zero/constant blocks after a different sub-future;
2. the pollers 0x2aeaef0 and 0x2cb6500: each has exactly two direct calls,
   both right after one of those byte stores, and no relocation names them;
   each copies its own +0x28..+0x38 (parent +0x248..+0x258) to +0x38;
3. 0x2c7d950, the caller of the second line counter 0x1563bc0: a loop that
   sleeps 60 s with clock_nanosleep(CLOCK_MONOTONIC), retries on EINTR,
   panics (std thread/unix.rs:581:17) on any other error, then copies a
   locked byte buffer and passes it to slot 0x64e1218 -> 0x1563bc0.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from artifacts import ROOT, check, manifest_item  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from freeze_snapshot_115 import (  # noqa: E402
    RELATIVE, SHA256, TARGET, fixed, read_va, relative_relocations, text)

PACKET = ROOT / 'research/work-items/RE-008-parent-mode-bytes-115'

PARENTS = {'0x2ae41e0': (0x2ae41e0, 0x2ae6d66), '0x2cde430': (0x2cde430, 0x2ce0dd1)}
POLLERS = {0x2aeaef0: (0x2ae4627, 0x2ae548c), 0x2cb6500: (0x2cde6f4, 0x2cdf58b)}
SLEEP_SLOT, LINE_SLOT, LINE_FN = 0x64e11e8, 0x64e1218, 0x1563bc0
LOOP = (0x2c7d950, 0x2c7db49)
LOCATION = 0x64c3bc8

FIXED = {
    # parent A: tag-2 and tag-3 mode stores, then the poller call on rbx+0x220
    0x2ae4604: 'c6834802000002', 0x2ae461d: '4c8db320020000', 0x2ae4624: '4c89f7',
    0x2ae5469: 'c6834802000001', 0x2ae5482: '4c8db320020000', 0x2ae5489: '4c89f7',
    # parent B: same on r13+0x220
    0x2cde6d0: '41c6854802000002', 0x2cde6e7: '4d8db520020000', 0x2cde6ee: '4c89f7',
    0x2cdf567: '41c6854802000001', 0x2cdf57e: '4d8da520020000', 0x2cdf585: '4c89e7',
    # pollers: entry copies +0x28..+0x38 to +0x38
    0x2aeaf65: '0f104328', 0x2aeaf69: '0f114338',
    0x2cb6575: '0f104328', 0x2cb6579: '0f114338',
    # 0x2c7d950 loop
    0x2c7d972: '4c8b35', 0x2c7d980: '41bf3c000000', 0x2c7d9b9: 'bf01000000',
    0x2c7d9c6: '41ffd6', 0x2c7d9cd: '85c0', 0x2c7d9d1: '83f804',
    0x2c7d9fe: 'f0410fb04c2410', 0x2c7da78: 'ff15', 0x2c7da95: 'e9e6feffff',
    0x2c7da9d: 'ba00ca9a3b', 0x2c7dac1: '4c8d0d',
}
MODE_STORES = {0x2ae4604: 2, 0x2ae5469: 1, 0x2cde6d0: 2, 0x2cdf567: 1}
ZERO_BLOCK = 0x457d30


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
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(LINE_FN, "line fn", 1 << 64, -(1 << 63))
    _exact_int(LINE_SLOT, "line slot", 1 << 64, -(1 << 63))
    _exact_int(LOCATION, "location", 1 << 64, -(1 << 63))
    _exact_tuple(LOOP, "loop")
    _exact_pinned(LOOP, "loop")
    _exact_dict(MODE_STORES, "mode stores")
    _exact_pinned(MODE_STORES, "mode stores")
    _exact_path(PACKET, "packet")
    _exact_dict(PARENTS, "parents")
    _exact_pinned(PARENTS, "parents")
    _exact_dict(POLLERS, "pollers")
    _exact_pinned(POLLERS, "pollers")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_int(SLEEP_SLOT, "sleep slot", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_int(ZERO_BLOCK, "zero block", 1 << 64, -(1 << 63))

def dynsym_name(data, slot):
    _exact_data(data)
    _exact_int(slot, "slot", 1 << 128, -(1 << 128))
    secs = sections(data)
    rela = [s for s in secs if s['type'] == 4]
    dynsym = next(s for s in secs if s['name'] == '.dynsym')
    dynstr = next(s for s in secs if s['name'] == '.dynstr')
    for sec in rela:
        for va, info, _ in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
            if va == slot and info & 0xffffffff == 6:
                idx = info >> 32
                name_off = struct.unpack_from('<I', data, dynsym['offset'] + 24 * idx)[0]
                end = data.index(b'\0', dynstr['offset'] + name_off)
                return data[dynstr['offset'] + name_off:end].decode()
    raise ValueError(f'no GLOB_DAT at {slot:#x}')


def writes_248(data, lo, hi):
    """Stores to [reg+0x248] / [reg+0x249] (disp32, no SIB) in [lo, hi).

    Matches byte-immediate (c6), byte/word/qword register (88/89) and 16-byte
    (0f 11) stores, with an optional REX/0x66 prefix. Loads are not matched.
    """
    _exact_data(data)
    _exact_int(lo, "lo", 1 << 128, -(1 << 128))
    _exact_int(hi, "hi", 1 << 128, -(1 << 128))
    base, code = text(data)
    blob = code[lo - base:hi - base]
    out = []
    for disp in (0x248, 0x249):
        for m in re.finditer(re.escape(struct.pack('<I', disp)), blob):
            p = m.start()
            if p < 2:
                continue
            modrm = blob[p - 1]
            if modrm >> 6 != 2 or modrm & 7 == 4:
                continue
            if blob[p - 2] in (0xc6, 0x88, 0x89):
                start = p - 2
            elif p >= 3 and blob[p - 3:p - 1] == b'\x0f\x11':
                start = p - 3
            else:
                continue
            if start > 0 and (0x40 <= blob[start - 1] <= 0x4f or blob[start - 1] == 0x66):
                start -= 1
            out.append((lo + start, disp))
    return sorted(set(out))


def call_census(data, targets):
    """One pass over .text: direct E8 calls to each target."""
    _exact_data(data)
    _exact_targets(targets)
    base, code = text(data)
    out = {t: [] for t in targets}
    for m in re.finditer(rb'\xe8', code):
        i = m.start()
        if i + 5 <= len(code):
            t = base + i + 5 + struct.unpack_from('<i', code, i + 1)[0]
            if t in out:
                out[t].append(base + i)
    return out


def bind(data, fdes):
    _exact_data(data)
    _exact_list(fdes, "fdes")
    for _f in fdes:
        _exact_dict(_f, "fde")
        _exact_int(_f.get("start"), "fde start", 1 << 128, -(1 << 128))
        _exact_int(_f.get("end"), "fde end", 1 << 128, -(1 << 128))
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    rel = relative_relocations(data)
    census = call_census(data, list(POLLERS) + [LOOP[0]])
    for poller, sites in POLLERS.items():
        if sorted(census[poller]) != sorted(sites):
            raise ValueError(f'poller {poller:#x} call census changed')
        if poller in rel.values():
            raise ValueError(f'poller {poller:#x} gained a relocation')
    stores = {}
    for name, (lo, hi) in PARENTS.items():
        found = writes_248(data, lo, hi)
        bytes_ = [(v, d) for v, d in found if d == 0x248 and v in MODE_STORES]
        if sorted(v for v, _ in bytes_) != sorted(v for v in MODE_STORES if lo <= v < hi):
            raise ValueError(f'{name}: mode store census changed')
        if any(d == 0x249 for _, d in found):
            raise ValueError(f'{name}: a store to +0x249 appeared')
        wide = sorted(v for v, d in found if d == 0x248 and v not in MODE_STORES)
        stores[name] = {'mode_byte_stores': {hex(v): MODE_STORES[v] for v, _ in sorted(bytes_)},
                        'other_0x248_stores': [hex(v) for v in wide],
                        'stores_to_0x249': 0}
    zero = read_va(data, ZERO_BLOCK, 16)
    if zero != bytes(16):
        raise ValueError('zero block changed')
    if rel.get(LINE_SLOT) != LINE_FN:
        raise ValueError('line-count slot changed')
    if dynsym_name(data, SLEEP_SLOT) != 'clock_nanosleep':
        raise ValueError('sleep slot changed')
    ptr = rel[LOCATION]
    flen = struct.unpack('<Q', read_va(data, LOCATION + 8, 8))[0]
    line, col = struct.unpack('<II', read_va(data, LOCATION + 16, 8))
    path = read_va(data, ptr, flen).decode()
    if not path.endswith('library/std/src/sys/thread/unix.rs') or (line, col) != (581, 17):
        raise ValueError('loop panic Location changed')
    return {
        'target': RELATIVE, 'sha256': SHA256, 'task': 'RE-008', 'component': 'abci',
        'parents': stores,
        'zero_block_0x457d30': zero.hex(),
        'pollers': {hex(p): {'direct_calls': [hex(s) for s in sorted(sites)], 'relocations': 0,
                             'entry_copy': '+0x28..+0x38 -> +0x38'} for p, sites in POLLERS.items()},
        'line_count_loop': {
            'fn': [hex(v) for v in LOOP],
            'sleep': 'slot %s GLOB_DAT clock_nanosleep, edi=1 (CLOCK_MONOTONIC), r15d=0x3c (60 s)' % hex(SLEEP_SLOT),
            'eintr': 'eax == 4 retries; other non-zero -> panic at %s:%d:%d' % (path.split('/library/')[-1], line, col),
            'lock': '%s lock cmpxchg byte [r12+0x10]; contention -> slot 0x64e01f8 with 1000000000' % hex(0x2c7d9fe),
            'count': 'slot %s -> %s at %s, then jmp %s (sleep again)' % (hex(LINE_SLOT), hex(LINE_FN),
                                                                     hex(0x2c7da78), hex(0x2c7d980)),
            'callers': [hex(v) for v in census[LOOP[0]]],
        },
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    _exact_result(result, "result")
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
    _exact_tables()
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    data = binary.read_bytes()
    _, fdes, _ = fde_extents(data)
    result = bind(data, fdes)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'evidence.json').write_bytes(render(result))
    return result


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print(json.dumps({k: v['mode_byte_stores'] for k, v in result['parents'].items()}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
