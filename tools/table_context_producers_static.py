#!/usr/bin/env python3
"""RE-006 table-context producers: who makes the ctx objects behind the
six context-embedded gate-family sites (PR #2652 edge 1, first leg).

The family-callers packet pinned six call sites whose table argument is
`lea [ctx+0x90]` (an embedded table inside a context object).  This tool
traces ctx backwards from those six callers: level 0 (how each of the six
caller bodies obtains ctx), level 1 (a validated direct-call census of
the six caller bodies, giving nine frontier bodies and the exact
argument slot ctx arrives in), level 2 (a validated census of the nine
frontier bodies' callers), the P/Q funnel three of the level-2 paths
converge on (ctx = [P+0x450], P = [Q+0x20]), and a validated census of
every non-frame store to a +0x450 field in the binary.  It also pins the
negative: none of the traced bodies stores to the table header fields
[ctx+0xB0] (record base) or [ctx+0xB8] (record count).

Everything is re-derived from the pinned node #115 binary; body digests
are computed over the same normalized disassembly the exports carry.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from artifacts import ROOT as ARTIFACT_ROOT  # noqa: E402
from elf_index import sections  # noqa: E402
from gate_callee_static import (  # noqa: E402
    _bindings,
    _body_export,
    _decode,
    _digest,
    _fde_index,
    _rela_entries,
)

PACKET = ROOT / "research" / "work-items" / "RE-006-node115-table-context-producers"
BINARY = ARTIFACT_ROOT / "artifacts" / "node" / "115" / "hl-node"
EXPECTED_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Level 0: the six context-embedded sites from RE-006-node115-family-callers
# (records.json there): (call va, caller body, lea va, inner target).
LEVEL0 = [
    (0x2A8A054, 0x2A8A000, 0x2A8A044, 0x2BBC750),
    (0x2BE7E17, 0x2BDF8F0, 0x2BE7DE9, 0x2BBC750),
    (0x54B3288, 0x54A9C70, 0x54B325A, 0x5494720),
    (0x54BF8A9, 0x54B66B0, 0x54BF87B, 0x5494720),
    (0x55A1E32, 0x55A1DE0, 0x55A1E22, 0x5494720),
    (0x55A20A2, 0x55A2050, 0x55A2092, 0x5494720),
]
SMALL_CALLERS = {0x2A8A000, 0x55A1DE0, 0x55A2050}
# Frame slot where the large callers keep [arg0] (the ctx pointer).
LARGE_FRAME_SLOT = "0x18(%rsp)"

# Level 1 frontier bodies and the argument slot ctx arrives in, with the
# entry rows that prove the form (address -> substring of the AT&T text).
# ctx form -> a fragment of the entry row that proves it (AT&T text).
FRONTIER = {
    0x2BDF270: ("rdi", "%rdi,%rbx"),
    0x2A892F0: ("rdi", "%rdi,%r14"),
    0x2C31C70: ("rsi", "%rsi,%rbp"),
    0x5483F50: ("mem_rsi", "(%rsi),%r13"),
    0x55A05D0: ("rdi", "%rdi,%r14"),
    0x55746E0: ("rsi", "%rsi,%rbp"),
    0x5483850: ("mem_rsi", "(%rsi),%r13"),
    0x55A03C0: ("rdi", "%rdi,%r14"),
    0x5573D40: ("rsi", "%rsi,%rbp"),
}
# Bodies whose callers are censused at level 2 as well: the P-bodies and
# their single callers (the 224-byte once-getters).
P_BODIES = {0x2D23610, 0x5A06600, 0x5A04E40}
ONCE_GETTERS = {0x2774590, 0x56186C0, 0x56185E0}
# P install rows inside the once-getters' callers: the frame store that
# places P into the Q descriptor's +0x20 slot.
P_INSTALLS = [
    (0x59EC200, 0x59EC283, "mov    %r13,0x60(%rsp)", "P = [rcx+0x50] loaded at 0x59ec27f"),
    (0x4FCB590, 0x4FCB783, "mov    %rax,0x70(%rsp)", "P = r14+0x6b0 formed at 0x4fcb77e"),
    (0x5443930, 0x544398B, "mov    %rbp,0x20(%rsp)", "P = [rsi+0x50] loaded at 0x544397e"),
    (0x2B1DF60, 0x2B1E3D0, "mov    %rax,0xa0(%rsp)",
     "P = frame-embedded sub-object lea [rsp+0xd18] at 0x2b1e3c8; Q assembled at [rsp+0x80]"),
]
TRACED_BODIES = (
    set(FRONTIER) | P_BODIES | ONCE_GETTERS
    | {caller for _c, caller, _l, _t in LEVEL0}
    | {0x59EC200, 0x4FCB590, 0x5443930, 0x2B1DF60}
)
DUMP_LIMIT = 2000  # bodies at most this many bytes are exported in full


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
    _exact_path(ARTIFACT_ROOT, "artifact root")
    _exact_path(BINARY, "binary")
    _exact_int(DUMP_LIMIT, "dump limit", 1 << 512, -(1 << 512))
    _exact_str(EXPECTED_SHA256, "expected sha256")
    _exact_dict(FRONTIER, "frontier")
    _exact_pinned(FRONTIER, "frontier")
    _exact_str(LARGE_FRAME_SLOT, "large frame slot")
    _exact_list(LEVEL0, "level0")
    _exact_pinned(LEVEL0, "level0")
    _exact_set(ONCE_GETTERS, "once getters")
    _exact_pinned(ONCE_GETTERS, "once getters")
    _exact_path(PACKET, "packet")
    _exact_set(P_BODIES, "p bodies")
    _exact_pinned(P_BODIES, "p bodies")
    _exact_list(P_INSTALLS, "p installs")
    _exact_pinned(P_INSTALLS, "p installs")
    _exact_path(ROOT, "root")
    _exact_set(SMALL_CALLERS, "small callers")
    _exact_pinned(SMALL_CALLERS, "small callers")
    _exact_set(TRACED_BODIES, "traced bodies")
    _exact_pinned(TRACED_BODIES, "traced bodies")

def _owner(starts, fdes, va):
    if type(starts) not in (list, tuple):
        raise ValueError("starts must be an exact list or tuple")
    _exact_dict(fdes, "fdes")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    i = bisect.bisect_right(starts, va) - 1
    if i < 0:
        return None
    start = starts[i]
    return start if start <= va < fdes[start][0] else None


def _census(data, secs, fdes, starts, targets, rows_of):
    """Validated direct-E8 census: {target: [(site, caller_start)]}."""
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_dict(fdes, "fdes")
    if type(starts) not in (list, tuple):
        raise ValueError("starts must be an exact list or tuple")
    if type(targets) not in (list, tuple, set, frozenset):
        raise ValueError("targets must be an exact container")
    _exact_callable(rows_of, "rows_of")
    text = next(s for s in secs if s["name"] == ".text")
    va0, fo0, size = text["address"], text["offset"], text["size"]
    blob = data[fo0:fo0 + size]
    raw = {t: [] for t in targets}
    for m in re.finditer(rb"\xe8", blob):
        i = m.start()
        va = va0 + i
        tgt = va + 5 + struct.unpack_from("<i", blob, i + 1)[0]
        if tgt in raw:
            raw[tgt].append(va)
    slot_of = {}
    result = {}
    for tgt, sites in raw.items():
        good = []
        for va in sites:
            caller = _owner(starts, fdes, va)
            if caller is None:
                continue
            rows = rows_of(caller)
            row = rows.get(va)
            if row is None or not row[0].startswith("e8"):
                continue
            disp = struct.unpack("<i", bytes.fromhex(row[0][2:10]))[0]
            if va + 5 + disp != tgt:
                continue
            good.append((va, caller))
        result[tgt] = sorted(good)
    return result, slot_of


def _last_writes(rows, reg, before):
    _exact_dict(rows, "rows")
    _exact_str(reg, "reg")
    _exact_int(before, "before", 1 << 512, -(1 << 512))
    hits = []
    for a in sorted(rows):
        if a >= before:
            break
        text = rows[a][1]
        m = re.match(r"(\S+)\s+(.*)", text)
        if not m:
            continue
        mnem, ops = m.groups()
        parts = [p.strip() for p in ops.split(",")]
        if mnem in ("mov", "lea", "pop", "xor") and parts[-1] in (f"%{reg}", reg):
            hits.append((a, text))
        elif mnem.startswith("call") and reg == "rax":
            hits.append((a, text + " [rax is the return value]"))
    return hits


def _store450_census(data, secs, fdes, starts, rows_of):
    """Every validated store `mov [reg+0x450], src` whose base is not rsp.

    Raw byte candidates (REX.W 89 /r or C7 /0 with a disp32 of 0x450) are
    validated against the decoded rows of their containing FDE, so byte
    patterns inside other instructions never count.
    """
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_dict(fdes, "fdes")
    if type(starts) not in (list, tuple):
        raise ValueError("starts must be an exact list or tuple")
    _exact_callable(rows_of, "rows_of")
    text = next(s for s in secs if s["name"] == ".text")
    va0, fo0, size = text["address"], text["offset"], text["size"]
    blob = data[fo0:fo0 + size]
    disp = struct.pack("<i", 0x450)
    candidates = set()
    for m in re.finditer(re.escape(disp), blob):
        i = m.start()
        for modrm_off, op_off in ((i - 1, i - 2), (i - 2, i - 3)):
            if op_off < 1:
                continue
            modrm = blob[modrm_off]
            if not 0x80 <= modrm <= 0xBF:
                continue
            if (modrm_off == i - 1) != ((modrm & 7) != 4):
                continue
            op = blob[op_off]
            rex = blob[op_off - 1]
            if not 0x48 <= rex <= 0x4F:
                continue
            if op == 0x89 or (op == 0xC7 and (modrm >> 3) & 7 == 0):
                candidates.add(va0 + op_off - 1)
                break
    stores = []
    for va in sorted(candidates):
        fde = _owner(starts, fdes, va)
        if fde is None:
            continue
        row = rows_of(fde).get(va)
        if row is None:
            continue
        m = re.match(r"mov\w*\s+%?(\w+),0x450\(%(\w+)\)$", row[1].strip())
        if not m:
            # AT&T store form: mov <src>,0x450(%base)
            m2 = re.match(r"mov\w*\s+(.+),0x450\(%(\w+)\)$", row[1].strip())
            if not m2:
                continue
            src, base = m2.group(1), m2.group(2)
        else:
            src, base = m.group(1), m.group(2)
        if base == "rsp":
            continue
        stores.append({"site": va, "fde": fde, "base": base, "src": src,
                       "text": row[1]})
    return stores


def analyze(data=None):
    if data is not None:
        _exact_image_data(data, "data")
    if data is None:
        data = BINARY.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != EXPECTED_SHA256:
        raise SystemExit(f"binary sha256 {digest} != pinned {EXPECTED_SHA256}")
    secs = sections(data)
    fdes = _fde_index(data)
    starts = sorted(fdes)
    cache = {}

    def rows_of(start):
        if start not in cache:
            cache[start] = _decode(data, secs, start, fdes[start][0])
        return cache[start]

    frames = []
    exports = {}

    def note_body(start):
        end = fdes[start][0]
        dg = _digest(data, secs, start, end)
        frames.append(f"{start:#x}..{end:#x} ({end - start} bytes) sha256 {dg}")
        if end - start <= DUMP_LIMIT:
            exports[start] = _body_export(data, start, end)
        return dg

    # --- level 0 -------------------------------------------------------
    level0 = []
    for call, caller, lea, target in LEVEL0:
        rows = rows_of(caller)
        lea_row = rows[lea][1]
        assert "lea" in lea_row and "0x90(" in lea_row and ",%rcx" in lea_row, lea_row
        if caller in SMALL_CALLERS:
            form = "ctx is the caller body's own rdi (arg0)"
        else:
            reload_re = re.compile(r"mov\s+0x18\(%rsp\),%rbx")
            reloads = [(a, t) for a, (_r, t) in rows.items() if reload_re.search(t)]
            assert reloads, caller
            form = ("ctx is [arg0], saved to the frame slot " + LARGE_FRAME_SLOT
                    + " at entry and reloaded into rbx before the lea")
        level0.append({
            "call": call, "caller": caller, "lea": lea, "inner_target": target,
            "lea_text": lea_row, "ctx_form": form,
        })
        note_body(caller)

    # --- level 1 -------------------------------------------------------
    targets1 = sorted({caller for _c, caller, _l, _t in LEVEL0})
    census1, _ = _census(data, secs, fdes, starts, set(targets1), rows_of)
    level1 = []
    intra = []
    frontier_seen = set()
    for tgt in targets1:
        for site, caller in census1[tgt]:
            rows = rows_of(caller)
            rec = {
                "target": tgt, "site": site, "caller": caller,
                "caller_end": fdes[caller][0],
                "bindings": _bindings(rows, site),
            }
            if caller in {c for _x, c, _l, _t in LEVEL0}:
                intra.append(rec)  # a large caller body calling a small one
            else:
                level1.append(rec)
                frontier_seen.add(caller)
    assert frontier_seen == set(FRONTIER), (
        f"frontier mismatch: {sorted(frontier_seen ^ set(FRONTIER))}")
    assert len(intra) == 3, intra
    for body, (form, frag) in FRONTIER.items():
        rows = rows_of(body)
        hits = [a for a in sorted(rows) if a < body + 0x40 and frag in rows[a][1]]
        assert hits, (body, frag)
        note_body(body)

    # --- level 2 -------------------------------------------------------
    census2, _ = _census(data, secs, fdes, starts, set(FRONTIER), rows_of)
    level2 = []
    for tgt in sorted(FRONTIER):
        for site, caller in census2[tgt]:
            rows = rows_of(caller)
            level2.append({
                "target": tgt, "site": site, "caller": caller,
                "caller_end": fdes[caller][0],
                "bindings": _bindings(rows, site),
            })

    # --- P/Q funnel ----------------------------------------------------
    census_p, _ = _census(data, secs, fdes, starts, P_BODIES, rows_of)
    census_o, _ = _census(data, secs, fdes, starts, ONCE_GETTERS, rows_of)
    pq = {"p_body_callers": {}, "once_callers": {}, "p_installs": []}
    for body in sorted(P_BODIES):
        sites = census_p[body]
        assert len(sites) == 1, (body, sites)
        site, caller = sites[0]
        assert caller in ONCE_GETTERS, (body, caller)
        rows = rows_of(caller)
        assert any("0x20(%rsi),%rsi" in t and a < site
                   for a, (_r, t) in rows.items()), caller
        pq["p_body_callers"][f"{body:#x}"] = {
            "site": site, "caller": caller,
            "bindings": _bindings(rows, site),
            "p_form": "P is [the once-getter's rsi + 0x20]",
        }
        note_body(body)
        note_body(caller)
    for body in sorted(ONCE_GETTERS):
        lst = []
        for site, caller in census_o[body]:
            rows = rows_of(caller)
            lst.append({"site": site, "caller": caller,
                        "caller_end": fdes[caller][0],
                        "bindings": _bindings(rows, site)})
            note_body(caller)
        pq["once_callers"][f"{body:#x}"] = lst
    for fde, addr, frag, note in P_INSTALLS:
        rows = rows_of(fde)
        assert frag in rows[addr][1], (fde, addr, rows[addr][1])
        pq["p_installs"].append({"fde": fde, "store": addr,
                                 "text": rows[addr][1], "note": note})

    # --- ctx pointer store census (+0x450) ------------------------------
    stores = _store450_census(data, secs, fdes, starts, rows_of)
    store_records = []
    for st in stores:
        rows = rows_of(st["fde"])
        src = st["src"].strip().lstrip("%")
        writers = _last_writes(rows, src, st["site"]) if src in {
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        } else []
        last = writers[-1][1] if writers else None
        if last and "call" in last:
            kind = "call-return"
        elif last and ("(%r" in last or "(%rsp" in last):
            kind = "field-load"
        elif last and last.startswith("lea"):
            kind = "address-of"
        elif src.startswith("$"):
            kind = "immediate"
        else:
            kind = "register-forward"
        store_records.append({**st, "src_last_writer": last, "kind": kind})

    # --- negative: no traced body writes the table header scalars -------
    # Scalar stores to [reg+0xB0] / [reg+0xB8] (the gate header's base and
    # count slots, at ctx+0xB0 / ctx+0xB8) must not occur in any traced
    # body.  Vector stores are recorded separately: the three hits are
    # one clone-shaped bulk copy per P-body (a contiguous frame-to-heap
    # copy spanning +0x30..+0xF8 of a small record), not header writes.
    header_re = re.compile(r",0xb[08]\(%(?!rsp)")
    offenders = []
    bulk_touches = []
    for body in sorted(TRACED_BODIES):
        rows = rows_of(body)
        for a, (_raw, text) in rows.items():
            if not header_re.search(text):
                continue
            mnem = text.split(None, 1)[0]
            rec = {"body": body, "addr": a, "text": text}
            if mnem in ("mov", "movq", "movl"):
                offenders.append(rec)
            elif mnem in ("movups", "movaps", "movdqu", "movdqa"):
                bulk_touches.append(rec)
    assert not offenders, offenders

    payload = {
        "question": (
            "RE-006 gate family, edge 1 first leg: the six context-embedded "
            "sites bind the gate table argument as lea [ctx+0x90]. Who makes "
            "the ctx objects, and what fills the embedded table header at "
            "ctx+0x90 (+0x20 record base, +0x28 record count)?"
        ),
        "binary_sha256": digest,
        "level0_sites": level0,
        "level1_census": level1,
        "intra_family_edges": intra,
        "frontier_forms": {f"{b:#x}": f for b, (f, _e) in FRONTIER.items()},
        "level2_census": level2,
        "pq_funnel": pq,
        "ctx_pointer_stores_0x450": store_records,
        "table_header_store_offenders": offenders,
        "table_header_bulk_copy_touches": bulk_touches,
        "counts": {
            "level0": len(level0),
            "level1_sites": len(level1),
            "intra_family_edges": len(intra),
            "frontier_bodies": len(FRONTIER),
            "level2_sites": len(level2),
            "ctx_pointer_stores_0x450": len(store_records),
            "table_header_bulk_copy_touches": len(bulk_touches),
        },
    }
    return payload, sorted(set(frames)), exports


def generate(data, out_dir):
    """Write records.json, frames.txt and the body exports into out_dir."""
    _exact_image_data(data, "data")
    _exact_path_or_text(out_dir, "out_dir")
    _exact_tables()
    payload, frames, exports = analyze(data)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "records.json").write_text(
        json.dumps(payload, indent=1, sort_keys=True) + "\n")
    (out / "frames.txt").write_text("\n".join(frames) + "\n")
    for start, text in exports.items():
        (out / f"body_{start:x}.txt").write_text(text)
    return payload


def main():
    _exact_tables()
    payload = generate(BINARY.read_bytes(), PACKET)
    print(json.dumps(payload["counts"], indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
