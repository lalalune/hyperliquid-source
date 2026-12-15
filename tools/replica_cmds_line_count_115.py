#!/usr/bin/env python3
"""Bind how node #115 counts lines in a replica_cmds file, and where the startup check flag comes from (74th stage).

Continues the stage 73 packet (open PR #6069). That packet found that the
startup helper 0x595b1a0 adds the line count from 0x1500e50 to the newest
command file's first height. This tool binds:

1. 0x1500e50: a '.lz4' suffix test (dword 0x347a6c2e at the end of the
   path); an '.lz4' path only runs a Once initialiser for the lazy cell
   0x64f01c0 (value word relocated to 0x1568de0, state 0x64f01d8) and then
   jumps back to the same code path as any other file;
2. the command: an argv of three slices, "wc" (2 bytes, 0x4659f2), "-l"
   (2 bytes, 0x4659f4) and the path, passed to 0x15b0450, which joins
   them with the separator at 0x468cca (" ") through 0x150d100;
3. the runner: slot 0x64e0960 (relocated to 0x1536720) starts "/bin/sh"
   (7 bytes, 0x466adc) with "-c" (2 bytes, 0x466ada) and the joined string,
   and its error text is 'Shell::output() failed. cmd: "{}". output: "{}"'
   (0x442e16);
4. the parse: a base-10 loop (mov edi, 10) over the output, with the error
   text 'file_n_lines empty wc output {}' (0x442df6);
5. the startup flag: the byte that 0x2b41b70 tests before calling slot
   0x64e7720 (cmp r12b, 1) is future byte +0x1; 0x2af0660 builds the future
   from its own state bytes +0x0..+0x10, and the poller 0x2aeaef0 fills that
   state at +0x1728 from its stack at rsp+0x320.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import direct_calls, fixed, read_va, relative_relocations, rip_target

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-replica-cmds-line-count-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

LINE_COUNT = 0x1500e50
JOIN = 0x15b0450
SHELL = 0x1536720
SHELL_SLOT = 0x64e0960
LAZY_CELL = 0x64f01c0
LAZY_INIT = 0x1568de0
STARTUP = 0x2b41b70
STARTUP_CALLER = 0x2af0660

FIXED = {
    0x1500e71: '817c37fc2e6c7a34',      # cmp dword [rdi+rsi-4], '.lz4'
    0x1500e79: '750e',                  # jne 0x1500e89 (not .lz4)
    0x1500e81: '85c0',                  # test eax, eax (Once state)
    0x1500e83: '0f8595030000',          # jne 0x150121e (run the Once)
    0x1500e95: '48c744242802000000',    # len "wc" = 2
    0x1500eaa: '48c744243802000000',    # len "-l" = 2
    0x1500eb3: '48897c2440',            # argv[2].ptr = path
    0x1500eb8: '4889742448',            # argv[2].len
    0x1500ed1: '488d542420',            # lea rdx, [rsp+0x20] (argv)
    0x15011a8: 'bf0a000000',            # mov edi, 10 (decimal parse)
    0x1501262: '4889df',                # mov rdi, rbx (path back)
    0x1501265: '4c89f6',                # mov rsi, r14
    0x1501268: 'e91cfcffff',            # jmp 0x1500e89 (same command)
    0x1536752: 'ba07000000',            # len "/bin/sh" = 7
    0x1536776: 'ba02000000',            # len "-c" = 2
    0x2b41bae: '440fb66301',            # movzx r12d, byte [rbx+0x1]
    0x2b41d32: '4180fc01',              # cmp r12b, 1
    0x2b41d36: '0f8593010000',          # jne 0x2b41ecf (skip the check)
    0x2af07ef: '488b7b01',              # mov rdi, [rbx+0x1]
    0x2af082f: '48895329',              # mov [rbx+0x29], rdx
    0x2af087d: '410f100c24',            # movups xmm1, [r12] (r12 = rbx+0x28)
    0x2af09f0: '660f7f8424f0050000',    # movdqa [rsp+0x5f0], xmm0 (future +0x0)
    0x2aec10d: '660f6f842420030000',    # movdqa xmm0, [rsp+0x320]
    0x2aec116: 'f30f7f8328170000',      # movdqu [rbx+0x1728], xmm0
}
REFERENCES = (
    (0x1500e7b, b'\x8b\x05', 6, LAZY_CELL + 0x18),
    (0x1500e89, b'\x48\x8d\x05', 7, 0x4659f2),
    (0x1500e9e, b'\x48\x8d\x05', 7, 0x4659f4),
    (0x1500ed6, b'\xe8', 5, JOIN),
    (0x1500f1a, b'\xff\x15', 6, SHELL_SLOT),
    (0x150118b, b'\x48\x8d\x3d', 7, 0x442df6),
    (0x150121e, b'\x48\x8d\x05', 7, LAZY_CELL),
    (0x15b052f, b'\x48\x8d\x0d', 7, 0x468cca),
    (0x15b0546, b'\xe8', 5, 0x150d100),
    (0x1536743, b'\x48\x8d\x35', 7, 0x466adc),
    (0x1536767, b'\x48\x8d\x35', 7, 0x466ada),
    (0x1536865, b'\x48\x8d\x35', 7, 0x442e16),
    (0x2b41d3c, b'\xff\x15', 6, 0x64e7720),
    (0x595bb9c, b'\xff\x15', 6, 0x64e0958),        # mapper -> line count slot
    (0x2af0a5f, b'\xe8', 5, STARTUP),
    (0x2aec151, b'\xe8', 5, STARTUP_CALLER),
)
STRINGS = {
    0x4659f2: b'wc',
    0x4659f4: b'-l',
    0x468cca: b' ',
    0x466adc: b'/bin/sh',
    0x466ada: b'-c',
    0x442df7: b'file_n_lines empty wc output ',
    0x442e17: b'Shell::output() failed. cmd: "',
}
LINE_COUNT_SLOT = 0x64e0958
RELOCATIONS = {SHELL_SLOT: SHELL, LAZY_CELL: LAZY_INIT, LINE_COUNT_SLOT: LINE_COUNT}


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
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(JOIN, "join", 1 << 512, -(1 << 512))
    _exact_int(LAZY_CELL, "lazy cell", 1 << 512, -(1 << 512))
    _exact_int(LAZY_INIT, "lazy init", 1 << 512, -(1 << 512))
    _exact_int(LINE_COUNT, "line count", 1 << 512, -(1 << 512))
    _exact_int(LINE_COUNT_SLOT, "line count slot", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCATIONS, "relocations")
    _exact_pinned(RELOCATIONS, "relocations")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_int(SHELL, "shell", 1 << 512, -(1 << 512))
    _exact_int(SHELL_SLOT, "shell slot", 1 << 512, -(1 << 512))
    _exact_int(STARTUP, "startup", 1 << 512, -(1 << 512))
    _exact_int(STARTUP_CALLER, "startup caller", 1 << 512, -(1 << 512))
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")

def call_census(data, targets):
    """One pass over .text: direct E8 calls to each target."""
    _exact_image_data(data, "data")
    if type(targets) not in (list, tuple):
        raise ValueError("targets must be an exact list or tuple")
    import re
    import struct
    from freeze_snapshot_115 import text
    base, code = text(data)
    out = {t: [] for t in targets}
    for m in re.finditer(rb'\xe8', code):
        i = m.start()
        if i + 5 <= len(code):
            dest = base + i + 5 + struct.unpack_from('<i', code, i + 1)[0]
            if dest in out:
                out[dest].append(base + i)
    return out


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    for va, raw in STRINGS.items():
        if read_va(data, va, len(raw)) != raw:
            raise ValueError(f'string at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in RELOCATIONS.items():
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')
    calls = call_census(data, (LINE_COUNT, JOIN, STARTUP, STARTUP_CALLER))
    if calls[LINE_COUNT] or calls[STARTUP_CALLER] != [0x2aec151]:
        raise ValueError('call census changed')
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'line_count': {
            'fn': hex(LINE_COUNT),
            'direct_calls': [hex(v) for v in calls[LINE_COUNT]],
            'reached_via': 'slot %s (R_X86_64_RELATIVE) from the stage 73 mapper at %s' % (hex(LINE_COUNT_SLOT), hex(0x595bb9c)),
            'lz4_suffix_test': hex(0x1500e71) + " cmp dword [rdi+rsi-4], 0x347a6c2e ('.lz4')",
            'lz4_path': 'Once on lazy cell %s (value word -> %s, state %s), then jmp %s: same command'
                        % (hex(LAZY_CELL), hex(LAZY_INIT), hex(LAZY_CELL + 0x18), hex(0x1500e89)),
            'argv': ['wc (0x4659f2, 2)', '-l (0x4659f4, 2)', 'path (rdi, rsi)'],
            'join': '%s joins argv with %s via %s' % (hex(JOIN), "0x468cca ' '", hex(0x150d100)),
            'join_direct_calls': len(calls[JOIN]),
            'runner': 'slot %s -> %s: "/bin/sh" (0x466adc, 7) "-c" (0x466ada, 2) + joined string; '
                      'error "Shell::output() failed. cmd: ..." (0x442e16)' % (hex(SHELL_SLOT), hex(SHELL)),
            'parse': 'base-10 loop (mov edi, 10 at 0x15011a8); empty output -> "file_n_lines empty wc output {}" (0x442df6)',
        },
        'startup_flag': {
            'test': hex(0x2b41d32) + ' cmp r12b, 1 on future byte +0x1 (0x2b41bae), else skip slot 0x64e7720',
            'startup_direct_calls': [hex(v) for v in calls[STARTUP]],
            'future_source': '0x2af0660 state +0x0..+0x10 -> state +0x28 (0x2af07ef, 0x2af082f) -> rsp+0x5a0 '
                             '(0x2af087d) -> future +0x0 (0x2af09f0)',
            'state_source': 'poller 0x2aeaef0 rsp+0x320 -> state +0x1728 (0x2aec10d, 0x2aec116); call 0x2aec151',
            'caller_direct_calls': [hex(v) for v in calls[STARTUP_CALLER]],
        },
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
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
    print('line_count calls=%s startup calls=%s' % (result['line_count']['direct_calls'],
                                                   result['startup_flag']['startup_direct_calls']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
