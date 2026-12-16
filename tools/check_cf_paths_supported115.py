#!/usr/bin/env python3
"""Reconstruction of node #115 rocksdb::CheckCFPathsSupported.

Target: rocksdb::CheckCFPathsSupported(const DBOptions&,
const ColumnFamilyOptions&) at 0x5d8bb50..0x5d8bc55 (261 B, single
FDE) in node #115 (work/hl-node-115.bin, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The helper ColumnFamilyData::ValidateOptions (open PR #6449) calls
once, at site 0x5d8e4a7, as its fourth check. This packet supersedes
the reference oracle for this function in the #6449 packet with the
full reconstruction.

Whole-FDE facts (verified live, see --live):
- Signature: Status by value (hidden sret out in rdi = rax),
  db_options in rsi, cf_options in rdx. Stack canary used (stored
  0x38(%rsp), checked at the epilogue 0x5d8bbab; a failure calls
  __stack_chk_fail at 0x5d8bc50).
- Checks in binary order (upstream RocksDB v8.1.1
  db/column_family.cc:173-192, read live this cycle), first
  failure wins, else OK:
  1. compaction_style (+0xe8, u8) <= 1 (kCompactionStyleLevel 0 /
     kCompactionStyleUniversal 1) -> OK regardless of paths
     (cmpb $0x1,0xe8(%rdx); jbe 0x5d8bb97).
  2. cf_paths (+0x2c8..+0x2d0, vector<DbPath>, 0x28 B per element)
     byte size > 0x28 (more than one path) -> NotSupported,
     "More than one CF paths are only supported in universal and
     level compaction styles. " (84 B, 0x956f18).
  3. cf_paths empty AND db_paths (+0x70..+0x78, vector<DbPath>)
     byte size > 0x28 (more than one path) -> NotSupported,
     "More than one DB paths are only supported in universal and
     level compaction styles. " (84 B, 0x963340).
  4. Else OK: out = {0, 0, nullptr} (movl/movw/movq at 0x5d8bb97).
- Both error paths build their Slices on the stack (msg2 =
  {0x4376fd, 0} at 0x20(%rsp)/0x28(%rsp), msg at 0x10(%rsp)/
  0x18(%rsp) with len 0x54) and share the single Status ctor call
  at 0x5d8bc0e (0x61cf670, census-bound, status.o): out, code 3,
  subcode 0, &msg, &msg2, severity 0. Bytes +0x6..+0x7 of out are
  never written by any path -- the model zeroes them and records
  them as unwritten padding.
- The FDE has NO .cold FDE and NO LSDA (the .eh_frame record at
  section offset 0x34ba28 has length 0x18, range 0x105, aug_len 0):
  no landing pad, no catch, no cleanup. A throw from the Status
  ctor (bad_alloc) propagates straight through; the canary is
  checked only on normal returns, so a throw is never masked by
  a canary failure -- unlike the LSDA packets, a BadAlloc with a
  bad canary still propagates as BadAlloc.
- The byte-size comparisons are exact: cf_paths/db_paths sizes
  are begin/end pointer differences, so the > 0x28 test is a
  > 1 element test for real vectors (DbPath is 0x28 B: string
  0x20 + target_size u64 +0x20). The model takes element counts
  as inputs and multiplies by 0x28.

Environment limits: no cargo/rustc/git-lfs/Ghidra on this VM. The
target binary is never executed. Status state_ buffers are
deterministic heap ids, not real pointers.
"""

import hashlib
import json
import random
import struct
import subprocess
import sys
from pathlib import Path

ARTIFACT_SHA256 = ("a6e2897cd051213d004802deca416e8eca62b7a8278fa39f"
                   "249e98c3867b5301")
START = 0x5D8BB50
END = 0x5D8BC55
BODY_SHA256 = ("938266cf7f2128574dad9589c1fca12b9f3a2e26b65311"
               "4864225eca844fac82")
SOURCE_SHA256 = ("d73784256e42332d25457e317f03abf7d3e5c4d6a0514e"
                 "b979f2ea5c25cb1334")
RELOCATIONS = ("132:kind2;144:kind2;191:kind4;238:kind2;250:kind2;"
               "257:kind4")
MEMBER = "25dac13516458d4d-column_family.o"
SYMBOL = ("_ZN7rocksdb21CheckCFPathsSupportedERKNS_9DBOptionsE"
          "RKNS_19ColumnFamilyOptionsE")
# FDE record in .eh_frame (section offset 0x34ba28): length 0x18,
# range 0x105, aug_len 0 -- no LSDA pointer, no landing pad.
FDE_SECTION_OFFSET = 0x34BA28
FDE_LENGTH = 0x18
FDE_RANGE = 0x105
# Engine callees (census-bound unless noted).
STATUS_CTOR = 0x61CF670
STACK_CHK_FAIL = 0x63F0D70
EMPTY_MSG2_ADDR = 0x4376FD

CODE = {"kOk": 0, "kNotFound": 1, "kCorruption": 2, "kNotSupported": 3,
        "kInvalidArgument": 4, "kIOError": 5, "kMergeInProgress": 6,
        "kIncomplete": 7, "kShutdownInProgress": 8, "kTimedOut": 9,
        "kAborted": 10, "kBusy": 11, "kExpired": 12, "kTryAgain": 13,
        "kCompactionTooLarge": 14, "kColumnFamilyDropped": 15}
CODE_NAME = {v: k for k, v in CODE.items()}

# The two error messages, byte-verified against .rodata.
# (message, address, length)
MESSAGES = {
    "cf_paths": ("More than one CF paths are only supported in "
                 "universal and level compaction styles. ",
                 0x956F18, 84),
    "db_paths": ("More than one DB paths are only supported in "
                 "universal and level compaction styles. ",
                 0x963340, 84),
}
# The checks in binary order: (n, kind, code_name).
CHECKS = [
    (1, "cf_paths", "kNotSupported"),
    (2, "db_paths", "kNotSupported"),
]
# Callers: (site, caller start, caller name, member).
CALLERS = [
    (0x5D8E4A7, 0x5D8E3B0, "ColumnFamilyData::ValidateOptions",
     "25dac13516458d4d-column_family.o"),
]
PACKET = Path(__file__).resolve().parents[1] / "research" / \
    "work-items" / \
    "re-002-node115-rocksdb-check-cf-paths-supported-115"
CASES = PACKET / "cases.tsv"


class BadAlloc(Exception):
    """std::bad_alloc raised inside the Status ctor (new char[]
    failed). `partial` is the half-built out Status for the ctor
    case: code/subcode/severity already written, state_ still
    nullptr. This FDE has no LSDA, so there is no pad and no
    cleanup: the exception propagates straight through, and a
    bad canary never masks it (the canary is checked only on
    normal returns)."""

    def __init__(self, message="simulated BadAlloc"):
        _exact_str(message, "message")
        super().__init__(message)
        self.partial = None
        self.site = None
        self.pad = None
        self.cleanup = []


class StackCheckFailed(Exception):
    """__stack_chk_fail: the stack canary did not match on a
    normal return (the epilogue at 0x5d8baae). A throw never
    reaches the epilogue, so a throw is not masked by a canary
    failure in this FDE."""

    def __init__(self, message="stack canary mismatch"):
        _exact_str(message, "message")
        super().__init__(message)
        self.site = None
        self.pad = None
        self.cleanup = []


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
    _exact_str(ARTIFACT_SHA256, "artifact sha256")
    _exact_str(BODY_SHA256, "body sha256")
    _exact_list(CALLERS, "callers")
    _exact_pinned(CALLERS, "callers")
    _exact_path(CASES, "cases")
    _exact_list(CHECKS, "checks")
    _exact_pinned(CHECKS, "checks")
    _exact_dict(CODE, "code")
    _exact_pinned(CODE, "code")
    _exact_dict(CODE_NAME, "code name")
    _exact_pinned(CODE_NAME, "code name")
    _exact_int(EMPTY_MSG2_ADDR, "empty msg2 addr", 1 << 512, -(1 << 512))
    _exact_int(END, "end", 1 << 512, -(1 << 512))
    _exact_int(FDE_LENGTH, "fde length", 1 << 512, -(1 << 512))
    _exact_int(FDE_RANGE, "fde range", 1 << 512, -(1 << 512))
    _exact_int(FDE_SECTION_OFFSET, "fde section offset", 1 << 512, -(1 << 512))
    _exact_str(MEMBER, "member")
    _exact_dict(MESSAGES, "messages")
    _exact_pinned(MESSAGES, "messages")
    _exact_path(PACKET, "packet")
    _exact_str(RELOCATIONS, "relocations")
    _exact_str(SOURCE_SHA256, "source sha256")
    _exact_int(STACK_CHK_FAIL, "stack chk fail", 1 << 512, -(1 << 512))
    _exact_int(START, "start", 1 << 512, -(1 << 512))
    _exact_int(STATUS_CTOR, "status ctor", 1 << 512, -(1 << 512))
    _exact_str(SYMBOL, "symbol")
    _exact_dict(THROW_SITES, "throw sites")
    _exact_pinned(THROW_SITES, "throw sites", allow_bool=True)
    _exact_list(_CHECK_FAIL_OVERRIDES, " check fail overrides")
    _exact_pinned(_CHECK_FAIL_OVERRIDES, " check fail overrides")

def _state_id(message):
    """Deterministic heap id for a Status state_ buffer."""
    _exact_str(message, "message")
    return "state:" + hashlib.sha256(message.encode()).hexdigest()[:16]


class Status:
    """A RocksDB Status as the ctor at 0x61cf670 lays it out
    (16 bytes): code u8 +0x0, subcode u8 +0x1, severity u8 +0x2,
    padding +0x3..+0x7 (the ctor writes +0x3..+0x5 zero; +0x6..+0x7
    are never written by any path in this FDE and are modelled
    zero), state_ +0x8 (None = nullptr, else the message string
    held in the heap buffer)."""

    __slots__ = ("code", "subcode", "severity", "state")

    def __init__(self, code=0, subcode=0, severity=0, state=None):
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        _exact_int(subcode, "subcode", 1 << 512, -(1 << 512))
        _exact_int(severity, "severity", 1 << 512, -(1 << 512))
        if state is not None:
            _exact_str(state, "state")
        self.code = code
        self.subcode = subcode
        self.severity = severity
        self.state = state  # None, or a message string

    @classmethod
    def ok(cls):
        return cls(0, 0, 0, None)

    @classmethod
    def error(cls, code_name, message, subcode=0, severity=0):
        _exact_str(code_name, "code_name")
        _exact_str(message, "message")
        _exact_int(subcode, "subcode", 1 << 512, -(1 << 512))
        _exact_int(severity, "severity", 1 << 512, -(1 << 512))
        return cls(CODE[code_name], subcode, severity, message)

    def is_ok(self):
        return self.code == 0

    def state_id(self):
        return None if self.state is None else _state_id(self.state)

    def state_buffer(self):
        """The exact heap buffer the ctor builds for this status:
        msg + NUL (msg2 is always empty for this FDE)."""
        if self.state is None:
            return None
        return self.state.encode() + b"\x00"

    def state_alloc(self):
        """Bytes allocated by the ctor: len(msg) + 1 (the NUL)."""
        if self.state is None:
            return 0
        return len(self.state.encode()) + 1

    def image(self):
        buf = bytearray(16)
        buf[0] = self.code
        buf[1] = self.subcode
        buf[2] = self.severity
        # +0x3..+0x7 stay zero (padding; +0x6..+0x7 unwritten).
        struct.pack_into("<Q", buf, 8, 0 if self.state is None else
                         int(self.state_id()[6:], 16))
        return bytes(buf)

    def as_dict(self):
        return {"code": self.code,
                "code_name": CODE_NAME.get(self.code, "?"),
                "subcode": self.subcode, "severity": self.severity,
                "state": self.state,
                "state_bytes_hex": None if self.state is None else
                self.state_buffer().hex(),
                "state_alloc": self.state_alloc(),
                "image_hex": self.image().hex()}

    def __eq__(self, other):
        return isinstance(other, Status) and \
            (self.code, self.subcode, self.severity, self.state) == \
            (other.code, other.subcode, other.severity, other.state)

    def __repr__(self):
        return "Status(%s, sub=%d, sev=%d, state=%r)" % (
            CODE_NAME.get(self.code, self.code), self.subcode,
            self.severity, self.state)


def status_ctor(code, message, msg2="", subcode=0, severity=0,
                alloc_ok=True, site=None, pad=None, cleanup=None):
    """The Status ctor 0x61cf670 as the binary implements it.

    Writes code/subcode/severity into out, zeroes +0x3..+0x5 and
    state_, then allocates `new char[size+1]` (size = len(msg) +
    (len(msg2) ? len(msg2)+2 : 0)), copies msg, appends ": " + msg2
    when msg2 is non-empty, NUL-terminates, and stores the buffer
    as state_. If the allocation fails, raises BadAlloc with the
    half-built status attached (code/subcode/severity written,
    state_ still None); with no LSDA the exception propagates
    with no cleanup. The ctor's trailing delete[] of the old
    state_ is dead: state_ was zeroed before the read, so it
    never fires."""
    _exact_int(code, "code", 1 << 512, -(1 << 512))
    _exact_str(message, "message")
    _exact_str(msg2, "msg2")
    _exact_int(subcode, "subcode", 1 << 512, -(1 << 512))
    _exact_int(severity, "severity", 1 << 512, -(1 << 512))
    _exact_bool(alloc_ok, "alloc_ok")
    if site is not None:
        _exact_int(site, "site", 1 << 512, -(1 << 512))
    if pad is not None:
        _exact_int(pad, "pad", 1 << 512, -(1 << 512))
    if cleanup is not None:
        _exact_list(cleanup, "cleanup")
    _exact_tables()
    out = Status(code, subcode, severity, None)
    if not alloc_ok:
        err = BadAlloc()
        err.partial = out
        err.site = site
        err.pad = pad
        err.cleanup = list(cleanup or [])
        raise err
    if msg2:
        out.state = message + ": " + msg2
    else:
        out.state = message
    return out


def default_db_options():
    """DBOptions fields this FDE reads. Defaults are the upstream
    v8.1.1 defaults; they are model inputs, not binary claims.
    `db_paths_count` is the number of DbPath elements in the
    db_paths vector (+0x70..+0x78); the default DBOptions carries
    exactly one path."""
    _exact_tables()
    return {
        # +0x70..+0x78 db_paths (vector<DbPath>, 0x28 B per element).
        "db_paths_count": 1,
    }


def default_cf_options():
    """ColumnFamilyOptions fields this FDE reads. Defaults are the
    upstream v8.1.1 defaults (options.h); they are model inputs,
    not binary claims. `compaction_style` is the u8 enum byte at
    +0xe8 (0 = kCompactionStyleLevel, 1 = kCompactionStyleUniversal,
    2 = kCompactionStyleFIFO, 3 = kCompactionStyleNone); the default
    is level. `cf_paths_count` is the number of DbPath elements in
    cf_paths (+0x2c8..+0x2d0); the default is empty."""
    _exact_tables()
    return {
        # +0xe8 compaction_style (u8 enum).
        "compaction_style": 0,
        # +0x2c8..+0x2d0 cf_paths (vector<DbPath>, 0x28 B per element).
        "cf_paths_count": 0,
    }


# ---------------------------------------------------------------- model

# Throw sites: (fail_at name, call address, LSDA pad, ctor site?).
# This FDE has NO LSDA, so every pad is None and every cleanup is
# empty: a throw propagates straight through with no cleanup and
# no pad canary check. Both error paths share the single Status
# ctor call at 0x5d8bc0e; the two fail_at names differ only in
# which error path reaches it.
THROW_SITES = {
    "status-ctor:cf-paths": (0x5D8BC0E, None, True),
    "status-ctor:db-paths": (0x5D8BC0E, None, True),
}


def _failing_check(db_options, cf_options):
    """The first failing check number (1-2), or 0 when all pass.
    Follows the binary's control flow exactly: the
    compaction_style gate first (style <= 1 passes regardless of
    paths), then the cf_paths size test, then the empty-cf_paths
    db_paths size test."""
    _exact_dict(db_options, "db_options")
    _exact_dict(cf_options, "cf_options")
    if cf_options["compaction_style"] <= 1:
        return 0
    if cf_options["cf_paths_count"] * 0x28 > 0x28:
        return 1
    if cf_options["cf_paths_count"] == 0 and \
            db_options["db_paths_count"] * 0x28 > 0x28:
        return 2
    return 0


def check_cf_paths_supported(db_options, cf_options, canary_ok=True,
                             alloc_ok=True, fail_at=None):
    """The reconstructed helper: rocksdb::CheckCFPathsSupported
    0x5d8bb50..0x5d8bc55.

    Runs the checks in binary order and returns the first non-OK
    status, or OK.

    `fail_at` names a throwing call (see THROW_SITES): the
    exception propagates with no cleanup (no LSDA). `alloc_ok=False`
    fails the Status ctor with BadAlloc and the half-built status
    attached. A canary failure on a normal return raises
    StackCheckFailed; a throw never reaches the epilogue, so the
    throw is not masked by a canary failure -- and with no LSDA
    there is no pad canary check either, so BadAlloc + a bad
    canary still propagates as BadAlloc.
    Returns the resulting Status."""
    _exact_dict(db_options, "db_options")
    _exact_dict(cf_options, "cf_options")
    _exact_bool(canary_ok, "canary_ok")
    _exact_bool(alloc_ok, "alloc_ok")
    if fail_at is not None:
        _exact_str(fail_at, "fail_at")
    _exact_tables()
    def _ctor(code_name, message, site):
        # The Status ctor at the single call site 0x5d8bc0e; on
        # BadAlloc the exception propagates with no cleanup.
        if fail_at == site:
            err = BadAlloc()
            err.partial = Status(CODE[code_name], 0, 0, None)
            err.site, err.pad = THROW_SITES[site][0], None
            err.cleanup = []
            raise err
        return status_ctor(CODE[code_name], message, "",
                           alloc_ok=alloc_ok, site=THROW_SITES[site][0],
                           pad=None, cleanup=[])

    def _epilogue(result):
        # The canary check at 0x5d8bbab.
        if not canary_ok:
            raise StackCheckFailed("stack canary mismatch")
        return result

    # 1. compaction_style (+0xe8, u8) <= 1: level or universal ->
    # OK regardless of paths (0x5d8bb6b cmpb; jbe 0x5d8bb97).
    if cf_options["compaction_style"] <= 1:
        return _epilogue(Status.ok())
    # 2. cf_paths byte size > 0x28 (more than one DbPath) ->
    # NotSupported (0x5d8bb74..0x5d8bb8c -> error block 0x5d8bbc8).
    if cf_options["cf_paths_count"] * 0x28 > 0x28:
        msg, _a, _l = MESSAGES["cf_paths"]
        out = _ctor("kNotSupported", msg, "status-ctor:cf-paths")
        return _epilogue(out)
    # 3. cf_paths empty and db_paths byte size > 0x28 (more than
    # one DbPath) -> NotSupported (0x5d8bc20..0x5d8bc2c -> error
    # block 0x5d8bc32). A non-empty cf_paths with exactly one
    # element falls through to OK without ever reading db_paths.
    if cf_options["cf_paths_count"] == 0 and \
            db_options["db_paths_count"] * 0x28 > 0x28:
        msg, _a, _l = MESSAGES["db_paths"]
        out = _ctor("kNotSupported", msg, "status-ctor:db-paths")
        return _epilogue(out)
    # 4. OK path: out = {0, 0, nullptr} (0x5d8bb97).
    return _epilogue(Status.ok())


# ---------------------------------------------------------------- cases

def _status_dict(status):
    _exact_obj(status, "status")
    return status.as_dict()


def _opts(inputs):
    _exact_dict(inputs, "inputs")
    db_opts = default_db_options()
    db_opts.update(inputs.get("db_overrides", {}))
    cf_opts = default_cf_options()
    cf_opts.update(inputs.get("cf_overrides", {}))
    return db_opts, cf_opts


def run_case(inputs):
    """Run one case and return the expected outputs."""
    _exact_dict(inputs, "inputs")
    group = inputs["group"]
    if group == "checks":
        db_opts, cf_opts = _opts(inputs)
        result = check_cf_paths_supported(db_opts, cf_opts)
        return {"result": _status_dict(result),
                "failed_check": _failing_check(db_opts, cf_opts)}
    if group == "status":
        kind = inputs["kind"]
        if kind == "ok":
            st = Status.ok()
            return {"status": _status_dict(st)}
        if kind == "error":
            n = inputs["check"]
            _n, _k, code_name = CHECKS[n - 1]
            msg = MESSAGES["cf_paths" if n == 1 else "db_paths"][0]
            st = status_ctor(CODE[code_name], msg, "")
            return {"status": _status_dict(st),
                    "check": n, "message": msg}
        if kind == "ctor-msg2":
            st = status_ctor(CODE["kNotSupported"],
                             inputs["message"], inputs["msg2"])
            return {"status": _status_dict(st),
                    "joined": st.state}
        if kind == "cf-paths-message":
            msg = MESSAGES["cf_paths"][0]
            st = status_ctor(CODE["kNotSupported"], msg, "")
            return {"status": _status_dict(st), "message": msg}
        if kind == "db-paths-message":
            msg = MESSAGES["db_paths"][0]
            st = status_ctor(CODE["kNotSupported"], msg, "")
            return {"status": _status_dict(st), "message": msg}
        raise ValueError("unknown status kind %r" % kind)
    if group == "throw":
        db_opts, cf_opts = _opts(inputs)
        try:
            result = check_cf_paths_supported(
                db_opts, cf_opts,
                canary_ok=inputs.get("canary_ok", True),
                alloc_ok=inputs.get("alloc_ok", True),
                fail_at=inputs.get("fail_at"))
        except BadAlloc as err:
            return {"error": "BadAlloc",
                    "cause_message": str(err),
                    "site": None if err.site is None else hex(err.site),
                    "pad": None if err.pad is None else hex(err.pad),
                    "cleanup": err.cleanup,
                    "partial": None if err.partial is None else
                    _status_dict(err.partial),
                    "canary_checked": False}
        except StackCheckFailed as err:
            return {"error": "StackCheckFailed", "message": str(err),
                    "site": None if err.site is None else hex(err.site),
                    "pad": None if err.pad is None else hex(err.pad),
                    "cleanup": err.cleanup,
                    "canary_checked": True}
        return {"error": None, "result": _status_dict(result),
                "canary_checked": True}
    if group == "bindings":
        db_opts, cf_opts = _opts(inputs)
        result = check_cf_paths_supported(db_opts, cf_opts)
        return {
            "caller_site": inputs["caller_site"],
            "result": _status_dict(result),
            "result_sha256": hashlib.sha256(
                result.image()).hexdigest(),
            "result_independent_of_caller": True,
            "body_sha256": BODY_SHA256,
            "source_sha256": SOURCE_SHA256,
            "relocations": RELOCATIONS,
            "engine_calls": {"status_ctor_0x61cf670":
                             0 if result.is_ok() else 1,
                             "stack_chk_fail_0x63f0d70": 0},
        }
    raise ValueError("unknown group %r" % group)


# One failing variant per check, as option overrides.
# (check number, {"db_overrides"/"cf_overrides": ...})
_CHECK_FAIL_OVERRIDES = [
    (1, {"cf_overrides": {"compaction_style": 2,
                          "cf_paths_count": 2}}),
    (2, {"cf_overrides": {"compaction_style": 2,
                          "cf_paths_count": 0},
         "db_overrides": {"db_paths_count": 2}}),
]

def _gen_group(rng, group, n):
    _exact_obj(rng, "rng")
    _exact_str(group, "group")
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    rows = []
    if group == "checks":
        modes = ["each", "pair", "boundary", "mixed"]
        for i in range(n):
            case_id = "%s-%04d" % (group, i)
            mode = modes[i % len(modes)]
            inputs = {"group": group, "case_id": case_id}
            if mode == "each":
                _n, overrides = _CHECK_FAIL_OVERRIDES[(i // 4) % 2]
                inputs.update(overrides)
            elif mode == "pair":
                # Both failures: check 1 must win.
                inputs["cf_overrides"] = {
                    "compaction_style": 2,
                    "cf_paths_count": 2}
                inputs["db_overrides"] = {"db_paths_count": 2}
            elif mode == "boundary":
                pick = i % 4
                if pick == 0:
                    # Level style ignores paths entirely.
                    inputs["cf_overrides"] = {
                        "compaction_style": 0,
                        "cf_paths_count": 2}
                    inputs["db_overrides"] = {"db_paths_count": 2}
                elif pick == 1:
                    # Universal style ignores paths entirely.
                    inputs["cf_overrides"] = {
                        "compaction_style": 1,
                        "cf_paths_count": 2}
                    inputs["db_overrides"] = {"db_paths_count": 2}
                elif pick == 2:
                    # One cf path: db_paths is never read.
                    inputs["cf_overrides"] = {
                        "compaction_style": 2,
                        "cf_paths_count": 1}
                    inputs["db_overrides"] = {"db_paths_count": 2}
                else:
                    # Empty cf_paths, one db path: OK.
                    inputs["cf_overrides"] = {
                        "compaction_style": 2,
                        "cf_paths_count": 0}
                    inputs["db_overrides"] = {"db_paths_count": 1}
            else:  # mixed
                inputs["cf_overrides"] = {
                    "compaction_style": rng.choice([0, 1, 2, 3, 4, 255]),
                    "cf_paths_count": rng.randrange(4)}
                inputs["db_overrides"] = {
                    "db_paths_count": rng.randrange(4)}
            expected = run_case(inputs)
            rows.append((group, case_id, inputs, expected))
    elif group == "status":
        for i in range(n):
            case_id = "%s-%04d" % (group, i)
            mode = i % 5
            if mode == 0:
                inputs = {"group": group, "case_id": case_id,
                          "kind": "ok"}
            elif mode == 1:
                inputs = {"group": group, "case_id": case_id,
                          "kind": "error", "check": (i % 2) + 1}
            elif mode == 2:
                inputs = {"group": group, "case_id": case_id,
                          "kind": "ctor-msg2",
                          "message": "a", "msg2": "b"}
            elif mode == 3:
                inputs = {"group": group, "case_id": case_id,
                          "kind": "cf-paths-message"}
            else:
                inputs = {"group": group, "case_id": case_id,
                          "kind": "db-paths-message"}
            expected = run_case(inputs)
            rows.append((group, case_id, inputs, expected))
    elif group == "throw":
        for i in range(n):
            case_id = "%s-%04d" % (group, i)
            mode = i % 6
            inputs = {"group": group, "case_id": case_id}
            if mode == 0:
                # BadAlloc in the Status ctor at each error site
                # (fail_at names the site; the inputs must reach
                # that error).
                check = (i // 6) % 2 + 1
                site = {1: "status-ctor:cf-paths",
                        2: "status-ctor:db-paths"}[check]
                _n, overrides = _CHECK_FAIL_OVERRIDES[check - 1]
                inputs.update(overrides)
                inputs["fail_at"] = site
            elif mode == 1:
                # Canary failure on a normal OK return.
                inputs["canary_ok"] = False
            elif mode == 2:
                # Canary failure on a normal error return.
                _n, overrides = _CHECK_FAIL_OVERRIDES[rng.randrange(2)]
                inputs.update(overrides)
                inputs["canary_ok"] = False
            elif mode == 3:
                # BadAlloc AND a bad canary: with no LSDA there is
                # no pad canary check, so the throw still
                # propagates as BadAlloc (not StackCheckFailed).
                site = rng.choice(["status-ctor:cf-paths",
                                   "status-ctor:db-paths"])
                _n, overrides = _CHECK_FAIL_OVERRIDES[
                    0 if site.endswith("cf-paths") else 1]
                inputs.update(overrides)
                inputs["fail_at"] = site
                inputs["alloc_ok"] = False
                inputs["canary_ok"] = False
            elif mode == 4:
                # alloc_ok=False with no fail_at: the ctor fails
                # only when an error path runs it.
                _n, overrides = _CHECK_FAIL_OVERRIDES[rng.randrange(2)]
                inputs.update(overrides)
                inputs["alloc_ok"] = False
            else:
                # alloc_ok=False with OK inputs: the ctor never
                # runs, so the result is OK (no exception).
                inputs["alloc_ok"] = False
            expected = run_case(inputs)
            rows.append((group, case_id, inputs, expected))
    elif group == "bindings":
        for i in range(n):
            case_id = "%s-%04d" % (group, i)
            inputs = {"group": group, "case_id": case_id,
                      "caller_site": "0x%x" % rng.choice(
                          [s for s, _k, _f, _n in CALLERS])}
            if rng.random() < 0.3:
                _n, overrides = _CHECK_FAIL_OVERRIDES[rng.randrange(2)]
                inputs.update(overrides)
            expected = run_case(inputs)
            rows.append((group, case_id, inputs, expected))
    return rows


def write_cases():
    _exact_tables()
    all_rows = []
    for gi, group in enumerate(["checks", "status", "throw", "bindings"]):
        rng = random.Random(115200 + gi)
        all_rows.extend(_gen_group(rng, group, 600))
    with open(CASES, "w") as fh:
        fh.write("group\tcase_id\tinputs_json\texpected_json\n")
        for group, case_id, inputs, expected in all_rows:
            fh.write("%s\t%s\t%s\t%s\n" % (
                group, case_id,
                json.dumps(inputs, sort_keys=True),
                json.dumps(expected, sort_keys=True)))
    print("wrote %d cases to %s" % (len(all_rows), CASES))


def verify_cases():
    _exact_tables()
    rows = []
    with open(CASES) as fh:
        header = fh.readline().rstrip("\n").split("\t")
        for line in fh:
            rows.append(dict(zip(header, line.rstrip("\n").split("\t"))))
    mismatches = 0
    for row in rows:
        inputs = json.loads(row["inputs_json"])
        expected = json.loads(row["expected_json"])
        got = run_case(inputs)
        if got != expected:
            mismatches += 1
            print("MISMATCH %s:\n  got %s\n  exp %s" % (
                row["case_id"], json.dumps(got, sort_keys=True),
                json.dumps(expected, sort_keys=True)))
            if mismatches >= 3:
                break
    print("verify: %d cases, %d mismatches" % (len(rows), mismatches))
    return mismatches == 0 and len(rows) == 2400


# ---------------------------------------------------------------- live

def _bin_path():
    _exact_tables()
    for path in (Path(__file__).resolve().parents[1] / 'artifacts' / 'node' / '115' / 'hl-node',):
        data = open(path, "rb").read()
        if hashlib.sha256(data).hexdigest() == ARTIFACT_SHA256:
            return path
    raise RuntimeError("node #115 artifact not materialized")


def _sections(data):
    _exact_image_data(data, "data")
    out = subprocess.check_output(
        ["readelf", "-lW", str(_bin_path())]).decode()
    secs = {}
    for line in out.splitlines():
        p = line.split()
        if p and p[0] == "LOAD":
            secs[int(p[2], 16)] = (int(p[1], 16), int(p[4], 16))
    return secs


def _va2off(secs, va):
    _exact_dict(secs, "secs")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    for v, (o, f) in secs.items():
        if v <= va < v + f:
            return o + (va - v)
    raise ValueError(hex(va))


def _read_va(data, secs, va, size):
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    return data[_va2off(secs, va):_va2off(secs, va) + size]


def _fde_hashes(data, secs):
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    legs = []
    census = json.load(open(
        Path(__file__).resolve().parents[1] / "research" / "work-items" /
        "RE-002-node115-vendor-census" / "census.json"))["records"]
    rec = {r["start"]: r for r in census}
    body = _read_va(data, secs, START, END - START)
    legs.append(("body hash",
                 hashlib.sha256(body).hexdigest() == BODY_SHA256,
                 hashlib.sha256(body).hexdigest()[:16]))
    r = rec[START]
    zeroed = bytearray(body)
    for rel in r["relocations"]:
        o, w = rel["offset"], rel["width"]
        zeroed[o:o + w] = b"\x00" * w
    legs.append(("source hash (%d relocations zeroed)"
                 % len(r["relocations"]),
                 hashlib.sha256(bytes(zeroed)).hexdigest()
                 == SOURCE_SHA256,
                 hashlib.sha256(bytes(zeroed)).hexdigest()[:16]))
    legs.append(("relocation list matches census",
                 ";".join("%d:kind%d" % (x["offset"], x["kind"])
                          for x in r["relocations"]) == RELOCATIONS,
                 "%d relocations" % len(r["relocations"])))
    legs.append(("census symbol",
                 r["symbol"] == SYMBOL, r["symbol"][-24:]))
    legs.append(("census member",
                 r["member"] == MEMBER, r["member"]))
    return legs


def _disasm(data, secs, start, end):
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    out = subprocess.check_output(
        ["objdump", "-d", "--start-address=0x%x" % start,
         "--stop-address=0x%x" % end, str(_bin_path())]).decode()
    return out


def _engine_calls(data, secs):
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    legs = []
    dis = _disasm(data, secs, START, END)
    counts = [
        ("status ctor 0x61cf670 x1",
         dis.count("call   61cf670") == 1,
         dis.count("call   61cf670")),
        ("__stack_chk_fail x1",
         dis.count("<__stack_chk_fail@plt>") == 1,
         dis.count("<__stack_chk_fail@plt>")),
        ("endbr64 x1",
         dis.count("endbr64") == 1, dis.count("endbr64")),
        ("canary refs %fs:0x28 x2 (store + epilogue check)",
         dis.count("%fs:0x28") == 2, dis.count("%fs:0x28")),
        ("msg2 lea 0x4376fd x2 (one per error path)",
         dis.count("# 4376fd") == 2, dis.count("# 4376fd")),
        ("total call lines 2",
         sum(1 for l in dis.splitlines() if "\tcall" in l) == 2,
         sum(1 for l in dis.splitlines() if "\tcall" in l)),
    ]
    legs.extend(counts)
    return legs


def _field_cmps(data, secs):
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    legs = []
    dis = _disasm(data, secs, START, END)
    checks = [
        ("compaction_style cmpb $0x1,0xe8(%rdx)",
         "cmpb   $0x1,0xe8(%rdx)" in dis),
        ("cf_paths end mov 0x2d0(%rdx)",
         "mov    0x2d0(%rdx),%rcx" in dis),
        ("cf_paths begin mov 0x2c8(%rdx)",
         "mov    0x2c8(%rdx),%rdx" in dis),
        ("cf_paths size cmp $0x28,%rdi",
         "cmp    $0x28,%rdi" in dis),
        ("cf_paths empty je to db_paths check",
         "je     5d8bc20" in dis),
        ("db_paths end mov 0x78(%rsi)",
         "mov    0x78(%rsi),%rdx" in dis),
        ("db_paths begin sub 0x70(%rsi)",
         "sub    0x70(%rsi),%rdx" in dis),
        ("db_paths size cmp $0x28,%rdx",
         "cmp    $0x28,%rdx" in dis),
        ("OK path writes out = {0,0,nullptr}",
         "movl   $0x0,(%rax)" in dis
         and "mov    %dx,0x4(%rax)" in dis
         and "movq   $0x0,0x8(%rax)" in dis),
        ("error message len 0x54 (84) shared",
         dis.count("movq   $0x54,0x18(%rsp)") == 1,
         dis.count("movq   $0x54,0x18(%rsp)")),
        ("error code 3 (NotSupported)",
         "mov    $0x3,%esi" in dis),
    ]
    for name, ok, *rest in checks:
        legs.append((name, ok, rest[0] if rest else None))
    return legs


def _messages(data, secs):
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    legs = []
    for key, (msg, addr, ln) in MESSAGES.items():
        raw = _read_va(data, secs, addr, ln)
        legs.append(("message %s byte-exact (%d B)" % (key, ln),
                     raw == msg.encode(), raw[:24].decode(errors="replace")))
    empty = _read_va(data, secs, EMPTY_MSG2_ADDR, 1)
    legs.append(("msg2 at 0x4376fd is the empty string",
                 empty == b"\x00", empty.hex()))
    return legs


def _eh_frame_record(data, target):
    """Walk .eh_frame records; return the FDE record for the
    function starting at `target`: (section offset, length,
    range, aug_len, lsda target)."""
    _exact_image_data(data, "data")
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    out = subprocess.check_output(
        ["readelf", "-SW", str(_bin_path())]).decode()
    off = None
    size = None
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 6 and p[1] == ".eh_frame":
            off = int(p[4], 16)
            size = int(p[5], 16)
    assert off is not None
    i = 0
    while i < size:
        length, cie = struct.unpack_from("<II", data, off + i)
        if length == 0:
            break
        if cie != 0:
            field = off + i + 8
            disp, = struct.unpack_from("<i", data, field)
            rng, = struct.unpack_from("<I", data, field + 4)
            if field + disp == target:
                aug_len = data[field + 8]
                lsda = None
                if aug_len == 4:
                    d, = struct.unpack_from("<i", data, field + 9)
                    lsda = field + 9 + d
                return (i, length, rng, aug_len, lsda)
        i += 4 + length
    raise ValueError("FDE not found for 0x%x" % target)


def _no_lsda(data, secs):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    legs = []
    sec_off, rec_len, rec_rng, aug_len, lsda = \
        _eh_frame_record(data, START)
    legs.append(("FDE record section offset 0x34ba28",
                 sec_off == FDE_SECTION_OFFSET, hex(sec_off)))
    legs.append(("FDE record length 0x18",
                 rec_len == FDE_LENGTH, hex(rec_len)))
    legs.append(("FDE range 0x105",
                 rec_rng == FDE_RANGE, hex(rec_rng)))
    legs.append(("FDE aug_len 0 (no LSDA pointer)",
                 aug_len == 0, aug_len))
    legs.append(("no LSDA (throws propagate straight through)",
                 lsda is None, None if lsda is None else hex(lsda)))
    return legs


def _caller_scan():
    _exact_tables()
    sys.path.insert(0, str(PACKET))
    import census as census_mod
    text_va, _off, text = census_mod.load_text()
    fdes = census_mod.load_fdes()
    starts = sorted(fdes)
    rows = []
    for site, kind, target in census_mod.raw_scan(text_va, text):
        if target != START:
            continue
        insn = census_mod.validate(text_va, text, fdes, starts, site,
                                   kind, target)
        if insn is not None:
            rows.append((site, kind))
    return rows


def live_engine_check():
    _exact_tables()
    data = open(_bin_path(), "rb").read()
    secs = _sections(data)
    legs = []
    legs += _fde_hashes(data, secs)
    legs += _engine_calls(data, secs)
    legs += _field_cmps(data, secs)
    legs += _messages(data, secs)
    legs += _no_lsda(data, secs)
    sites = _caller_scan()
    legs.append(("caller census: 1 call, 0 jumps, 0 lea refs",
                 sites == [(0x5D8E4A7, "call")],
                 sites))
    legs.append(("defaults validate OK",
                 check_cf_paths_supported(
                     default_db_options(),
                     default_cf_options()).is_ok(), None))
    for n, _k, code_name in CHECKS:
        _m, overrides = _CHECK_FAIL_OVERRIDES[n - 1]
        db_opts, cf_opts = _opts(overrides)
        st = check_cf_paths_supported(db_opts, cf_opts)
        msg = MESSAGES["cf_paths" if n == 1 else "db_paths"][0]
        legs.append(("check %d fails with its message" % n,
                     st.code == CODE[code_name] and st.state == msg,
                     "%s %r" % (CODE_NAME[st.code],
                                (st.state or "")[:24])))
    # First failure wins: check 1 masks check 2.
    db_opts, cf_opts = _opts({
        "cf_overrides": {"compaction_style": 2, "cf_paths_count": 2},
        "db_overrides": {"db_paths_count": 2}})
    legs.append(("check 1 masks check 2",
                 check_cf_paths_supported(db_opts, cf_opts).state ==
                 MESSAGES["cf_paths"][0], None))
    # Level and universal styles ignore the paths entirely.
    for style in (0, 1):
        db_opts, cf_opts = _opts({
            "cf_overrides": {"compaction_style": style,
                             "cf_paths_count": 2},
            "db_overrides": {"db_paths_count": 2}})
        legs.append(("style %d passes with 2 cf + 2 db paths" % style,
                     check_cf_paths_supported(db_opts, cf_opts).is_ok(),
                     None))
    # One cf path: db_paths is never read.
    db_opts, cf_opts = _opts({
        "cf_overrides": {"compaction_style": 2, "cf_paths_count": 1},
        "db_overrides": {"db_paths_count": 2}})
    legs.append(("one cf path passes with 2 db paths",
                 check_cf_paths_supported(db_opts, cf_opts).is_ok(),
                 None))
    # Empty cf_paths, one db path: OK.
    db_opts, cf_opts = _opts({
        "cf_overrides": {"compaction_style": 2, "cf_paths_count": 0},
        "db_overrides": {"db_paths_count": 1}})
    legs.append(("empty cf_paths + one db path passes",
                 check_cf_paths_supported(db_opts, cf_opts).is_ok(),
                 None))
    # Status ctor legs: state_ buffer is msg + NUL, alloc len+1.
    st = status_ctor(CODE["kNotSupported"], MESSAGES["cf_paths"][0],
                     "")
    legs.append(("ctor state_ buffer is msg + NUL",
                 st.state_buffer() == MESSAGES["cf_paths"][0].encode()
                 + b"\x00"
                 and st.state_alloc() == len(MESSAGES["cf_paths"][0]) + 1,
                 None))
    joined = status_ctor(CODE["kNotSupported"], "a", "b")
    legs.append(("ctor joins non-empty msg2 with ': '",
                 joined.state == "a: b", joined.state))
    # No-LSDA behavior: a BadAlloc with a bad canary still
    # propagates as BadAlloc (no pad canary check exists).
    try:
        check_cf_paths_supported(
            {"db_paths_count": 1},
            {"compaction_style": 2, "cf_paths_count": 2},
            canary_ok=False, fail_at="status-ctor:cf-paths")
        legs.append(("BadAlloc + bad canary propagates as BadAlloc",
                     False, "no exception"))
    except BadAlloc:
        legs.append(("BadAlloc + bad canary propagates as BadAlloc",
                     True, None))
    except StackCheckFailed:
        legs.append(("BadAlloc + bad canary propagates as BadAlloc",
                     False, "StackCheckFailed"))
    failed = 0
    for name, ok, detail in legs:
        print("%s %s%s" % ("PASS" if ok else "FAIL", name,
                           (" (%s)" % detail) if detail is not None else ""))
        failed += 0 if ok else 1
    print("live: %d legs, %d failed" % (len(legs), failed))
    return failed == 0


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--write-cases" in argv:
        write_cases()
    if "--verify-cases" in argv:
        ok = verify_cases()
        if not ok:
            return 1
    if "--live" in argv:
        ok = live_engine_check()
        if not ok:
            return 1
    if not argv:
        print("usage: %s [--write-cases] [--verify-cases] [--live]"
              % sys.argv[0])
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
