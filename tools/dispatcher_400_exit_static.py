#!/usr/bin/env python3
"""Static trace of the RE-002 CPU-feature dispatcher's
0x400-exit body at 0x5bb9a60.

PR #2749 (the RE-002 bit-9 F2 trace packet) traced the
dispatcher's bit-9 set-arm body, 0x5bba120 -- the SSSE3 form
of the ChaCha block function: four blocks worked in parallel
in transposed form, with feed-forward, and the state record's
64-bit counter advanced by 4 -- and pinned the dispatcher's
other exits without tracing them.  PR #2754 (the 0x4000-exit
packet) then traced the 0x4000-exit body 0x5bbb030 as the AVX
(VEX-encoded, 128-bit) form of the same function, and the
sign-exit packet traced the sign-bit exit body 0x5bbb630 as
the AVX2 (256-bit ymm) form.  The sign-exit packet left as
its next question, verbatim: "trace the dispatcher's
0x400-exit body at 0x5bb9a60..0x5bba11a (1,722 bytes) -- the
last untraced feature exit -- and name its operation:
whether it is a fourth form of the same ChaCha block
function, and how its counter/output contract compares to
the SSSE3, AVX and AVX2 forms now pinned."

This producer answers that question:

* it authenticates the whole capture (size + SHA-256) before
  any analysis, then pins the traced body by its FDE range
  (0x5bb9a60..0x5bba11a, 1,722 bytes) and by its SHA-256,
  re-derived from the binary alone through the section
  table;
* it traces the body in full: the entry (sub rsp,0x28) loads
  the same record rows at rdi (three 16-byte rows at
  [rdi], [rdi+0x10], [rdi+0x20]) and builds the same four
  counter rows (+0/+1/+2/+3) from the 64-bit counter at
  [rdi+0x20] -- here with pinsrd pairs, the construction
  the AVX form uses (vpinsrd), legacy-encoded, where the
  SSSE3 form builds its rows with movd and shuffle/or
  merging.  A test esi,esi gate sends a zero round count
  to a path that loads the doubled sigma; the round loop
  (head 0x5bb9b40, dec esi / jne back edge) runs the same
  ChaCha quarter-round network, and its rotation census is
  identical to the F2/AVX loop census on every count
  (32 paddd, 32 pxor, 16 pshufb, rotations 16/12/8/7 at
  8 each, pshufd lane rotations 0x39/0x4e/0x93 at 8/8/4).
  A shared epilogue advances the counter by 4, stores the
  rebuilt counter/nonce row back at [rdi+0x20] and writes
  256 bytes (four feed-forward ChaCha blocks) to rdx in
  16 vector stores, with the four constant-row sigma adds
  just before the merge and the other twelve inside the
  epilogue -- exactly the F2/AVX arrangement and contract;
* it names the difference, which is the instruction-set
  floor, one step above the SSSE3 form's: this is a fourth
  form of the same ChaCha block function, legacy-encoded
  like the SSSE3 form (no VEX prefix, no ymm operand, no
  vzeroupper) but built with pinsrd (SSE4.1) counter
  construction on top of the SSSE3 pshufb rotations -- an
  SSE4.1 form.  Corollaries: 1,722 bytes / 324 instructions
  against the SSSE3 form's 1,758 / 340, the AVX form's
  1,530 / 301 and the AVX2 form's 868 / 173; a
  214-instruction loop against 217, 189 and 84; a 0x28-byte
  frame against 0x38 (SSSE3), 0x68 (AVX) and none (AVX2);
  the same four 16-byte constants with the same reference
  pattern as the SSSE3/AVX forms (sigma twice, rotate-by-8
  mask twice, swap mask once, doubled sigma once on the
  zero-round path) where the AVX2 form reads 32-byte
  two-lane constants and never references the doubled
  sigma.  Part of the transposed state is stack-resident
  through the loop (four working slots at
  [rsp-0x80]..[rsp-0x50] are loaded and stored inside the
  loop), a pattern this body shares with the SSSE3 and AVX
  forms -- only the AVX2 form keeps its state in registers;
* it re-pins the selecting dispatcher (0x5bba800..0x5bbb030):
  the cached feature word through slot 0x64dfa60, all four
  exits in test order, and the 0x400 exit block (0x5bbafeb:
  add rsp,0xa8, four pops, jmp), whose jump enters this
  body with the dispatcher's own caller arguments
  (rdi, esi, rdx), so the body's ret returns straight to
  that caller;
* it censuses every direct E8/E9 transfer in .text whose
  target is the traced body (each raw hit validated
  against the disassembly of its containing FDE): exactly
  one jump, the dispatcher's 0x400 exit jump at 0x5bbaff8,
  and no call.

The comparison bodies (F2, 0x5bba120..0x5bba7fe, the AVX
form, 0x5bbb030..0x5bbb62a, and the AVX2 form,
0x5bbb630..0x5bbb994) are themselves hash-pinned and
re-traced for the shared contract points (loop rotation
census, counter advance and write-back, output stores,
epilogue feed-forward adds, stack summary, counter
construction counts), so the same-contract verdict is
re-derived, not quoted.

No captured code is executed.  GNU tools receive a private
byte-identical snapshot whose path is replaced by
``<authenticated-node115>`` in retained text.
"""

import hashlib
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZE = 105896032

BODY = (0x5BB9A60, 0x5BBA11A)
BODY_SHA256 = "24663d382ee225bf024a091df6fcf0293aaa29a6059c320ef321561f4c4e46f0"
BODY_INSNS = 324
F2_BODY = (0x5BBA120, 0x5BBA7FE)
F2_SHA256 = "e787f6af5ff38fbe899147dac51fec44e1d6887fa0a5ef131bd0a528c38f0245"
F2_INSNS = 340
AVX_BODY = (0x5BBB030, 0x5BBB62A)
AVX_SHA256 = "c04bc82ee291c06eb8e65fe73d86dd880a11f4ff06aec15c62956a579b916892"
AVX_INSNS = 301
SIGN_BODY = (0x5BBB630, 0x5BBB994)
SIGN_SHA256 = "963fe9acf58718076c5a6fa97b4cfc297cd0b8d73719ac18d50b7242bf72a944"
SIGN_INSNS = 173
DISPATCHER = (0x5BBA800, 0x5BBB030)
EXIT_JUMP = 0x5BBAFF8
EXPECTED_FDE_COUNT = 135313

SIGMA_VA = 0x4519C0
DBL_SIGMA_VA = 0x456C50
ROT8_VA = 0x4531C0
SWAP_VA = 0x452EC0

SIGMA = b"expand 32-byte k"
DBL_SIGMA = b"".join(
    struct.pack("<I", 2 * struct.unpack_from("<I", SIGMA, i)[0])
    for i in range(0, 16, 4))
ROT8_MASK = bytes([3, 0, 1, 2, 7, 4, 5, 6,
                   11, 8, 9, 10, 15, 12, 13, 14])
SWAP_MASK = bytes([14, 15, 12, 13, 2, 3, 0, 1,
                   6, 7, 4, 5, 10, 11, 8, 9])
EXPECTED_CONSTANTS = {
    SIGMA_VA: SIGMA,
    DBL_SIGMA_VA: DBL_SIGMA,
    ROT8_VA: ROT8_MASK,
    SWAP_VA: SWAP_MASK,
}
CONSTANT_SIZES = {
    SIGMA_VA: 16,
    DBL_SIGMA_VA: 16,
    ROT8_VA: 16,
    SWAP_VA: 16,
}

GATE = 0x5BB9AC5
GATE_JE = 0x5BB9ADA
LOOP_HEAD = 0x5BB9B40
LOOP_DEC = 0x5BB9F9E
LOOP_BACK = 0x5BB9FA0
SIGMA_ADD_LOAD = 0x5BB9FA6
ZERO_PATH = 0x5BB9FE5
POST_LOOP_JMP = 0x5BB9FE3
MERGE = 0x5BBA03B
WRITEBACK = 0x5BBA059
FRAME_RESTORE = 0x5BBA115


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
    _exact_tuple(AVX_BODY, "avx body")
    _exact_pinned(AVX_BODY, "avx body")
    _exact_int(AVX_INSNS, "avx insns", 1 << 512, -(1 << 512))
    _exact_str(AVX_SHA256, "avx sha256")
    _exact_tuple(BODY, "body")
    _exact_pinned(BODY, "body")
    _exact_int(BODY_INSNS, "body insns", 1 << 512, -(1 << 512))
    _exact_str(BODY_SHA256, "body sha256")
    _exact_dict(CONSTANT_SIZES, "constant sizes")
    _exact_pinned(CONSTANT_SIZES, "constant sizes")
    _exact_bytes(DBL_SIGMA, "dbl sigma")
    _exact_int(DBL_SIGMA_VA, "dbl sigma va", 1 << 512, -(1 << 512))
    _exact_tuple(DISPATCHER, "dispatcher")
    _exact_pinned(DISPATCHER, "dispatcher")
    _exact_int(EXIT_JUMP, "exit jump", 1 << 512, -(1 << 512))
    _exact_dict(EXPECTED_CONSTANTS, "expected constants")
    _exact_pinned(EXPECTED_CONSTANTS, "expected constants")
    _exact_int(EXPECTED_FDE_COUNT, "expected fde count", 1 << 512, -(1 << 512))
    _exact_dict(EXPECTED_LOOP_CENSUS, "expected loop census")
    _exact_pinned(EXPECTED_LOOP_CENSUS, "expected loop census")
    _exact_tuple(F2_BODY, "f2 body")
    _exact_pinned(F2_BODY, "f2 body")
    _exact_int(F2_INSNS, "f2 insns", 1 << 512, -(1 << 512))
    _exact_str(F2_SHA256, "f2 sha256")
    _exact_int(FRAME_RESTORE, "frame restore", 1 << 512, -(1 << 512))
    _exact_int(GATE, "gate", 1 << 512, -(1 << 512))
    _exact_int(GATE_JE, "gate je", 1 << 512, -(1 << 512))
    if type(INSN_LINE).__name__ != "Pattern":
        raise ValueError("insn line must be an exact pattern")
    _exact_int(LOOP_BACK, "loop back", 1 << 512, -(1 << 512))
    _exact_int(LOOP_DEC, "loop dec", 1 << 512, -(1 << 512))
    _exact_int(LOOP_HEAD, "loop head", 1 << 512, -(1 << 512))
    _exact_int(MERGE, "merge", 1 << 512, -(1 << 512))
    _exact_int(POST_LOOP_JMP, "post loop jmp", 1 << 512, -(1 << 512))
    _exact_dict(REG64, "reg64")
    _exact_pinned(REG64, "reg64")
    _exact_path(ROOT, "root")
    _exact_bytes(ROT8_MASK, "rot8 mask")
    _exact_int(ROT8_VA, "rot8 va", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_bytes(SIGMA, "sigma")
    _exact_int(SIGMA_ADD_LOAD, "sigma add load", 1 << 512, -(1 << 512))
    _exact_int(SIGMA_VA, "sigma va", 1 << 512, -(1 << 512))
    _exact_tuple(SIGN_BODY, "sign body")
    _exact_pinned(SIGN_BODY, "sign body")
    _exact_int(SIGN_INSNS, "sign insns", 1 << 512, -(1 << 512))
    _exact_dict(SIGN_LOOP_CENSUS, "sign loop census")
    _exact_pinned(SIGN_LOOP_CENSUS, "sign loop census")
    _exact_str(SIGN_SHA256, "sign sha256")
    _exact_int(SIZE, "size", 1 << 512, -(1 << 512))
    _exact_bytes(SWAP_MASK, "swap mask")
    _exact_int(SWAP_VA, "swap va", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_dict(WIDTH, "width")
    _exact_pinned(WIDTH, "width")
    _exact_int(WRITEBACK, "writeback", 1 << 512, -(1 << 512))
    _exact_int(ZERO_PATH, "zero path", 1 << 512, -(1 << 512))

def hx(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return f"0x{value:x}"


def shx(value):
    """Signed hex for stack displacements (-0x80, 0x0, 0x10)."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return f"-0x{-value:x}" if value < 0 else f"0x{value:x}"


# ---------------------------------------------------------------- ELF


def sections(data):
    _exact_image_data(data, "data")
    if data[:6] != b"\x7fELF\x02\x01" or len(data) < 64:
        raise ValueError("Expected ELF64 little-endian input")
    shoff = struct.unpack_from("<Q", data, 40)[0]
    entsize, count, names_index = struct.unpack_from("<HHH", data, 58)
    if entsize < 64 or not count or names_index >= count \
            or shoff + entsize * count > len(data):
        raise ValueError("Invalid or unsupported ELF section table")
    raw = []
    for index in range(count):
        name, typ, flags, addr, off, size = struct.unpack_from(
            "<IIQQQQ", data, shoff + index * entsize)
        if typ != 8 and off + size > len(data):
            raise ValueError("Section outside file")
        raw.append((name, typ, flags, addr, off, size))
    names_off = raw[names_index][4]
    result = []
    for name, typ, flags, addr, off, size in raw:
        end = data.index(b"\x00", names_off + name)
        result.append({
            "name": data[names_off + name:end].decode(),
            "type": typ, "flags": flags, "address": addr,
            "offset": off, "size": size,
        })
    return result


def va_to_offset(secs, va, length=1):
    """File offset of a VA through its section (never a fixed delta)."""
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    for sec in secs:
        if sec["type"] == 8 or sec["size"] == 0:
            continue
        if sec["address"] <= va and va + length <= sec["address"] + sec["size"]:
            return sec["offset"] + (va - sec["address"])
    raise ValueError(f"VA {va:#x} (+{length}) is in no file-backed section")


def readelf_frames(snapshot):
    _exact_path_or_text(snapshot, "snapshot")
    native = subprocess.check_output(
        ["readelf", "--debug-dump=frames", str(snapshot)], text=True)
    native = native.replace(str(snapshot), "<authenticated-node115>")
    ranges = []
    lines = {}
    for line in native.splitlines():
        m = re.match(
            r"^[0-9a-f]+ [0-9a-f]+ [0-9a-f]+ FDE cie=[0-9a-f]+ "
            r"pc=([0-9a-f]+)\.\.([0-9a-f]+)\s*$", line)
        if m:
            lo, hi = int(m.group(1), 16), int(m.group(2), 16)
            if hi > lo:
                ranges.append((lo, hi))
                lines[(lo, hi)] = line
    ranges.sort()
    return ranges, lines


# ---------------------------------------------------------------- disassembly

REG64 = {}
for _base, _aliases in {
    "rax": ("rax", "eax", "ax", "al", "ah"),
    "rbx": ("rbx", "ebx", "bx", "bl", "bh"),
    "rcx": ("rcx", "ecx", "cx", "cl", "ch"),
    "rdx": ("rdx", "edx", "dx", "dl", "dh"),
    "rsi": ("rsi", "esi", "si", "sil"),
    "rdi": ("rdi", "edi", "di", "dil"),
    "rbp": ("rbp", "ebp", "bp", "bpl"),
    "rsp": ("rsp", "esp", "sp", "spl"),
}.items():
    for _alias in _aliases:
        REG64[_alias] = _base
for _i in range(8, 16):
    for _alias, _canon in ((f"r{_i}", f"r{_i}"), (f"r{_i}d", f"r{_i}"),
                           (f"r{_i}w", f"r{_i}"), (f"r{_i}b", f"r{_i}")):
        REG64[_alias] = _canon

WIDTH = {}
for _alias in REG64:
    if _alias.startswith("r") and _alias[1:].isdigit():
        WIDTH[_alias] = 64
    elif _alias.endswith("d") and _alias[:-1][1:].isdigit():
        WIDTH[_alias] = 32
    elif _alias.endswith("w") and _alias[:-1][1:].isdigit():
        WIDTH[_alias] = 16
    elif _alias.endswith("b") and _alias[:-1][1:].isdigit():
        WIDTH[_alias] = 8
for _alias, _w in (("rax", 64), ("eax", 32), ("ax", 16), ("al", 8), ("ah", 8),
                   ("rbx", 64), ("ebx", 32), ("bx", 16), ("bl", 8), ("bh", 8),
                   ("rcx", 64), ("ecx", 32), ("cx", 16), ("cl", 8), ("ch", 8),
                   ("rdx", 64), ("edx", 32), ("dx", 16), ("dl", 8), ("dh", 8),
                   ("rsi", 64), ("esi", 32), ("si", 16), ("sil", 8),
                   ("rdi", 64), ("edi", 32), ("di", 16), ("dil", 8),
                   ("rbp", 64), ("ebp", 32), ("bp", 16), ("bpl", 8),
                   ("rsp", 64), ("esp", 32), ("sp", 16), ("spl", 8)):
    WIDTH[_alias] = _w

INSN_LINE = re.compile(r"^ ([0-9a-f]+):\t([0-9a-f ]*?)\s*\t(.*)$")


class Insn:
    __slots__ = ("va", "data", "text", "mnemonic", "operands", "comment")

    def __init__(self, va, data, text):
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_image_data(data, "data")
        _exact_str(text, "text")
        self.va = va
        self.data = data
        self.text = text
        parts = text.split(None, 1)
        self.mnemonic = parts[0] if parts else ""
        rest = parts[1] if len(parts) > 1 else ""
        if "#" in rest:
            ops, _, comment = rest.partition("#")
            self.operands = ops.strip()
            self.comment = comment.strip()
        else:
            self.operands = rest.strip()
            self.comment = ""

    @property
    def end(self):
        return self.va + len(self.data)

    def comment_target(self):
        m = re.match(r"^([0-9a-f]+)\b", self.comment)
        return int(m.group(1), 16) if m else None


def disassemble(snapshot, lo, hi):
    _exact_path_or_text(snapshot, "snapshot")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    native = subprocess.check_output(
        ["objdump", "-d", "-M", "intel",
         f"--start-address={lo:#x}", f"--stop-address={hi:#x}",
         str(snapshot)], text=True)
    native = native.replace(str(snapshot), "<authenticated-node115>")
    insns = []
    current = None
    for line in native.splitlines():
        m = INSN_LINE.match(line)
        if not m:
            continue
        va = int(m.group(1), 16)
        raw = bytes.fromhex(m.group(2).replace(" ", "")) \
            if m.group(2).strip() else b""
        body = m.group(3)
        if body == "":
            if current is not None:
                current.data += raw
            continue
        current = Insn(va, raw, body)
        insns.append(current)
    for insn in insns:
        if not (lo <= insn.va and insn.end <= hi):
            raise ValueError(f"insn {insn.va:#x} escapes FDE {lo:#x}..{hi:#x}")
    if not insns or insns[0].va != lo:
        raise ValueError(f"FDE {lo:#x} does not decode from its start")
    return native, insns


def split_operands(text):
    _exact_str(text, "text")
    parts = []
    depth = 0
    current = ""
    for ch in text:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += ch
    if current.strip():
        parts.append(current.strip())
    return parts


def parse_memory(operand):
    _exact_str(operand, "operand")
    m = re.match(r"^(?:(BYTE|WORD|DWORD|QWORD|XMMWORD|YMMWORD) PTR )?\[([^]]*)\]$",
                 operand)
    if not m:
        return None
    size = {"BYTE": 8, "WORD": 16, "DWORD": 32, "QWORD": 64,
            "XMMWORD": 128, "YMMWORD": 256, None: 64}[m.group(1)]
    inside = m.group(2).replace(" ", "")
    base = None
    index = None
    disp = 0
    for term in re.findall(r"[+-]?[^+-]+", inside):
        sign = -1 if term.startswith("-") else 1
        term = term.lstrip("+-")
        if term in REG64:
            if base is None:
                base = REG64[term]
            else:
                index = REG64[term]
        elif "*" in term:
            reg, _, _scale = term.partition("*")
            if reg in REG64:
                index = REG64[reg]
        elif term == "rip":
            base = "rip"
        elif term.startswith("0x"):
            disp += sign * int(term, 16)
        elif term.isdigit():
            disp += sign * int(term)
        else:
            return None
    return {"size": size, "base": base, "index": index, "disp": disp}


def parse_operand(operand):
    _exact_str(operand, "operand")
    operand = operand.strip()
    if operand in REG64:
        return ("reg", REG64[operand], WIDTH[operand], operand)
    mem = parse_memory(operand)
    if mem is not None:
        return ("mem", mem)
    if operand.startswith("0x") or operand.startswith("-0x"):
        return ("imm", int(operand, 16))
    if re.fullmatch(r"-?\d+", operand):
        return ("imm", int(operand))
    m = re.match(r"^([0-9a-f]+)\s*<", operand)
    if m:
        return ("addr", int(m.group(1), 16))
    return ("other", operand)


def base_mnemonic(mnemonic):
    """Strip the VEX 'v' prefix so the AVX and legacy-SSE forms
    of one vector instruction share a census name."""
    _exact_str(mnemonic, "mnemonic")
    if mnemonic.startswith("v") and mnemonic not in ("vzeroupper",):
        return mnemonic[1:]
    return mnemonic


def body_sha256(data, secs, lo, hi):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    off = va_to_offset(secs, lo, hi - lo)
    return hashlib.sha256(data[off:off + (hi - lo)]).hexdigest()


def branch_target(insn):
    _exact_obj(insn, "insn")
    ops = split_operands(insn.operands) if insn.operands else []
    if not ops:
        return None
    parsed = parse_operand(ops[0])
    return parsed[1] if parsed[0] == "addr" else None


def rip_refs(data, secs, insns):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    if type(insns) not in (list, tuple):
        raise ValueError("insns must be an exact list or tuple")
    refs = {}
    for insn in insns:
        if "rip" in insn.operands:
            target = insn.comment_target()
            if target is None:
                raise ValueError(
                    f"unresolved rip reference at {insn.va:#x}")
            if target not in refs:
                size = CONSTANT_SIZES.get(target, 16)
                off = va_to_offset(secs, target, size)
                blob = data[off:off + size]
                refs[target] = {
                    "address": hx(target),
                    "bytes": blob.hex(),
                    "ascii": "".join(
                        chr(b) if 32 <= b < 127 else "." for b in blob),
                    "referenced_from": [],
                }
            refs[target]["referenced_from"].append(hx(insn.va))
    return refs


# ---------------------------------------------------------------- trace


def loop_census(insns, head, back):
    if type(insns) not in (list, tuple):
        raise ValueError("insns must be an exact list or tuple")
    _exact_int(head, "head", 1 << 512, -(1 << 512))
    _exact_int(back, "back", 1 << 512, -(1 << 512))
    loop = [i for i in insns if head <= i.va <= back]

    def count(name, imm=None):
        n = 0
        for i in loop:
            if base_mnemonic(i.mnemonic) != name:
                continue
            if imm is not None:
                ops = split_operands(i.operands)
                if not ops \
                        or parse_operand(ops[-1]) != ("imm", imm):
                    continue
            n += 1
        return n

    pshufd_imms = {}
    for i in loop:
        if base_mnemonic(i.mnemonic) == "pshufd":
            imm = parse_operand(split_operands(i.operands)[-1])[1]
            pshufd_imms[hx(imm)] = pshufd_imms.get(hx(imm), 0) + 1
    return loop, {
        "paddd": count("paddd"),
        "pxor": count("pxor"),
        "pshufb": count("pshufb"),
        "rot16_pshuflw_0xb1": count("pshuflw", 0xB1),
        "rot16_pshufhw_0xb1": count("pshufhw", 0xB1),
        "rot12_psrld_0x14": count("psrld", 0x14),
        "rot12_pslld_0xc": count("pslld", 0xC),
        "rot7_psrld_0x19": count("psrld", 0x19),
        "rot7_pslld_0x7": count("pslld", 0x7),
        "pshufd_lane_rotations": pshufd_imms,
    }


EXPECTED_LOOP_CENSUS = {
    "paddd": 32,
    "pxor": 32,
    "pshufb": 16,
    "rot16_pshuflw_0xb1": 8,
    "rot16_pshufhw_0xb1": 8,
    "rot12_psrld_0x14": 8,
    "rot12_pslld_0xc": 8,
    "rot7_psrld_0x19": 8,
    "rot7_pslld_0x7": 8,
    "pshufd_lane_rotations": {"0x39": 8, "0x4e": 8, "0x93": 4},
}


SIGN_LOOP_CENSUS = {
    "paddd": 16,
    "pxor": 16,
    "pshufb": 8,
    "rot16_pshuflw_0xb1": 4,
    "rot16_pshufhw_0xb1": 4,
    "rot12_psrld_0x14": 4,
    "rot12_pslld_0xc": 4,
    "rot7_psrld_0x19": 4,
    "rot7_pslld_0x7": 4,
    "pshufd_lane_rotations": {"0x39": 4, "0x4e": 4, "0x93": 2},
}


def epilogue_contract(insns, merge):
    """The shared contract points of a ChaCha-form epilogue:
    counter advance add, the [rdi+0x20] write-back, the output
    stores to rdx and the feed-forward add count."""
    if type(insns) not in (list, tuple):
        raise ValueError("insns must be an exact list or tuple")
    _exact_int(merge, "merge", 1 << 512, -(1 << 512))
    epi = [i for i in insns if i.va >= merge]
    if not epi or epi[0].mnemonic != "add" \
            or epi[0].operands != "rax,0x4":
        raise ValueError(f"epilogue at {merge:#x} does not advance "
                         "the counter by 4")
    writeback = []
    out_stores = []
    for i in epi:
        ops = split_operands(i.operands) if i.operands else []
        if not ops:
            continue
        dst = parse_operand(ops[0])
        if dst[0] != "mem":
            continue
        if base_mnemonic(i.mnemonic) == "movdqa" \
                and dst[1]["base"] == "rdi" and dst[1]["disp"] == 0x20:
            writeback.append(hx(i.va))
        if base_mnemonic(i.mnemonic) in ("movdqu", "movups") \
                and dst[1]["base"] == "rdx":
            out_stores.append(dst[1]["disp"])
    if len(writeback) != 1:
        raise ValueError(f"epilogue write-back changed: {writeback}")
    if out_stores != list(range(0, 0x100, 0x10)):
        raise ValueError(f"epilogue output stores changed: {out_stores}")
    return {
        "merge": hx(merge),
        "counter_advance": "rax += 4 at " + hx(epi[0].va),
        "counter_writeback_site": writeback[0],
        "output_stores": [hx(d) for d in out_stores],
        "output_bytes": 256,
        "feed_forward_adds": sum(
            1 for i in epi if base_mnemonic(i.mnemonic) == "paddd"),
    }


def stack_summary(insns, head, back):
    """Uniform stack metric for every form: the rsp adjustment
    (frame size, or None when the body never adjusts rsp), the
    set of rsp-relative slots touched, and how many accesses
    fall inside the round loop.  An access is a store when the
    rsp-relative operand is the destination (operand 0) and a
    load otherwise."""
    if type(insns) not in (list, tuple):
        raise ValueError("insns must be an exact list or tuple")
    _exact_int(head, "head", 1 << 512, -(1 << 512))
    _exact_int(back, "back", 1 << 512, -(1 << 512))
    frame = None
    for i in insns:
        if i.mnemonic == "sub" and i.operands.startswith("rsp,"):
            frame = parse_operand(split_operands(i.operands)[1])[1]
            break
    slots = {}
    for i in insns:
        ops = split_operands(i.operands) if i.operands else []
        for pos, operand in enumerate(ops):
            parsed = parse_operand(operand)
            if parsed[0] == "mem" and parsed[1]["base"] == "rsp":
                entry = slots.setdefault(
                    parsed[1]["disp"],
                    {"stores": 0, "loads": 0, "in_loop": 0})
                entry["stores" if pos == 0 else "loads"] += 1
                if head <= i.va <= back:
                    entry["in_loop"] += 1
    return {
        "frame_bytes": frame,
        "slots": {shx(d): slots[d] for d in sorted(slots)},
        "accesses": sum(v["stores"] + v["loads"] for v in slots.values()),
        "in_loop_accesses": sum(v["in_loop"] for v in slots.values()),
        "working_slots_in_loop": [
            shx(d) for d in sorted(slots) if slots[d]["in_loop"] > 0],
    }


def trace_body(data, secs, insns):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    if type(insns) not in (list, tuple):
        raise ValueError("insns must be an exact list or tuple")
    lo, hi = BODY
    by_va = {i.va: i for i in insns}
    if insns[-1].mnemonic != "ret":
        raise ValueError("traced body does not end in ret")
    if any(i.mnemonic == "call" for i in insns):
        raise ValueError("traced body unexpectedly contains a call")

    # Frame: exactly one sub rsp,0x28 at the entry and one
    # add rsp,0x28 before the ret; nothing else adjusts rsp.
    adj = [(hx(i.va), i.mnemonic, i.operands) for i in insns
           if i.mnemonic in ("sub", "add")
           and i.operands.startswith("rsp")]
    if adj != [(hx(BODY[0]), "sub", "rsp,0x28"),
               (hx(FRAME_RESTORE), "add", "rsp,0x28")]:
        raise ValueError(f"traced body frame changed: {adj}")

    # Width: legacy encoding throughout -- no VEX-prefixed
    # mnemonic, no ymm operand, no vzeroupper.
    ymm_insns = [hx(i.va) for i in insns if "ymm" in i.text]
    if ymm_insns:
        raise ValueError(f"traced body gained ymm operands: {ymm_insns}")
    vex = sum(1 for i in insns if i.mnemonic.startswith("v"))
    if vex:
        raise ValueError(f"traced body gained VEX forms: {vex}")
    if any(i.mnemonic == "vzeroupper" for i in insns):
        raise ValueError("traced body gained a vzeroupper")

    branches = []
    for insn in insns:
        if insn.mnemonic.startswith("j"):
            branches.append({
                "site": hx(insn.va), "kind": insn.mnemonic,
                "target": hx(branch_target(insn))})
    expected_branches = [
        {"site": hx(GATE_JE), "kind": "je", "target": hx(ZERO_PATH)},
        {"site": hx(LOOP_BACK), "kind": "jne", "target": hx(LOOP_HEAD)},
        {"site": hx(POST_LOOP_JMP), "kind": "jmp", "target": hx(MERGE)},
    ]
    if branches != expected_branches:
        raise ValueError(f"traced body branches changed: {branches}")

    # Entry, up to the round-count gate: three 16-byte record
    # rows loaded with movdqa, the counter word into rax, three
    # lea variants (+1/+2/+3) and six pinsrd that build the
    # variant counter rows out of the loaded counter/nonce row.
    row_loads = []
    counter_load = []
    for insn in insns:
        if insn.va >= GATE:
            break
        ops = split_operands(insn.operands)
        if len(ops) != 2:
            continue
        src = parse_operand(ops[1])
        if src[0] != "mem" or src[1]["base"] != "rdi":
            continue
        if insn.mnemonic == "movdqa":
            row_loads.append((hx(insn.va), src[1]["disp"]))
        if insn.mnemonic == "mov" and src[1]["disp"] == 0x20:
            counter_load.append(hx(insn.va))
    if row_loads != [(hx(0x5BB9A64), 0), (hx(0x5BB9A68), 0x10),
                     (hx(0x5BB9A6E), 0x20)]:
        raise ValueError(f"traced body record loads changed: {row_loads}")
    if counter_load != [hx(0x5BB9A73)]:
        raise ValueError(f"traced body counter load changed: {counter_load}")
    counter_leas = [hx(i.va) for i in insns
                    if i.mnemonic == "lea" and i.va < GATE
                    and any(f"[rax+0x{k}]" in i.operands
                            for k in (1, 2, 3))]
    if counter_leas != [hx(0x5BB9A77), hx(0x5BB9A8F), hx(0x5BB9AAA)]:
        raise ValueError(
            f"counter variant construction changed: {counter_leas}")
    entry_pinsrd = [hx(i.va) for i in insns
                    if base_mnemonic(i.mnemonic) == "pinsrd"
                    and i.va < GATE]
    if entry_pinsrd != [hx(0x5BB9A7F), hx(0x5BB9A89), hx(0x5BB9A98),
                        hx(0x5BB9AA3), hx(0x5BB9AB3), hx(0x5BB9ABE)]:
        raise ValueError(
            f"counter pinsrd construction changed: {entry_pinsrd}")
    if any(base_mnemonic(i.mnemonic) == "movd" and i.va < GATE
           for i in insns):
        raise ValueError("traced body entry gained a movd construction")

    gate = by_va.get(GATE)
    if gate is None or gate.mnemonic != "test" \
            or gate.operands != "esi,esi":
        raise ValueError("round-count gate changed")

    # Constants: the same four 16-byte constants as the SSSE3
    # and AVX forms, with the same reference pattern (sigma
    # twice, rotate-by-8 mask twice, swap mask once, doubled
    # sigma once).
    refs = rip_refs(data, secs, insns)
    if set(refs) != set(EXPECTED_CONSTANTS):
        raise ValueError(f"traced body constants changed: {sorted(refs)}")
    for va, expected in EXPECTED_CONSTANTS.items():
        if bytes.fromhex(refs[va]["bytes"]) != expected:
            raise ValueError(f"constant at {va:#x} changed")
    expected_refs = {
        SIGMA_VA: [hx(0x5BB9AE0), hx(SIGMA_ADD_LOAD)],
        ROT8_VA: [hx(0x5BB9C5D), hx(0x5BB9EA0)],
        SWAP_VA: [hx(0x5BB9DB4)],
        DBL_SIGMA_VA: [hx(ZERO_PATH)],
    }
    for va, sites in expected_refs.items():
        if refs[va]["referenced_from"] != sites:
            raise ValueError(
                f"constant {va:#x} reference sites changed: "
                f"{refs[va]['referenced_from']}")

    loop_insns, census = loop_census(insns, LOOP_HEAD, LOOP_BACK)
    if census != EXPECTED_LOOP_CENSUS:
        raise ValueError(f"round-loop census changed: {census}")
    dec = by_va.get(LOOP_DEC)
    if dec is None or dec.mnemonic != "dec" or dec.operands != "esi":
        raise ValueError("loop counter decrement changed")

    # pshufb occurs only inside the loop (the rotate-by-8
    # step); every one of the 16 is a loop instruction.
    pshufb_sites = [hx(i.va) for i in insns
                    if base_mnemonic(i.mnemonic) == "pshufb"]
    if len(pshufb_sites) != census["pshufb"] or any(
            not (LOOP_HEAD <= i.va <= LOOP_BACK)
            for i in insns if base_mnemonic(i.mnemonic) == "pshufb"):
        raise ValueError(f"pshufb placement changed: {pshufb_sites}")

    zero_first = by_va.get(ZERO_PATH)
    if zero_first is None or zero_first.mnemonic != "movdqa" \
            or zero_first.comment_target() != DBL_SIGMA_VA:
        raise ValueError("zero-round doubled-sigma load changed")

    # The four constant-row sigma adds sit between the back
    # edge and the merge, fed by the sigma load at
    # SIGMA_ADD_LOAD.
    pre_merge = [hx(i.va) for i in insns
                 if LOOP_BACK < i.va < MERGE
                 and base_mnemonic(i.mnemonic) == "paddd"]
    if pre_merge != [hx(0x5BB9FAF), hx(0x5BB9FB4),
                     hx(0x5BB9FB9), hx(0x5BB9FC4)]:
        raise ValueError(f"pre-merge sigma adds changed: {pre_merge}")

    epilogue = epilogue_contract(insns, MERGE)
    if epilogue["counter_writeback_site"] != hx(WRITEBACK) \
            or epilogue["feed_forward_adds"] != 12:
        raise ValueError(f"epilogue contract changed: {epilogue}")

    stack = stack_summary(insns, LOOP_HEAD, LOOP_BACK)
    if stack["frame_bytes"] != 0x28 \
            or stack["accesses"] != 45 \
            or stack["in_loop_accesses"] != 22 \
            or stack["working_slots_in_loop"] != [
                shx(-0x80), shx(-0x70), shx(-0x60), shx(-0x50)]:
        raise ValueError(f"traced body stack shape changed: {stack}")
    for disp in (-0x40, -0x30, -0x20, -0x10, 0x0, 0x10):
        slot = stack["slots"].get(shx(disp))
        if slot != {"stores": 1, "loads": 1, "in_loop": 0}:
            raise ValueError(
                f"initial-row slot {disp:#x} shape changed: {slot}")

    return {
        "body": f"{hx(lo)}..{hx(hi)}",
        "bytes": hi - lo,
        "insns": len(insns),
        "sha256": BODY_SHA256,
        "calls": 0,
        "entry": [i.text for i in insns[:8]],
        "frame": "sub rsp,0x28 at the entry (0x5bb9a60), "
                 "restored by add rsp,0x28 just before the ret "
                 "(0x5bba115); ten rsp-relative slots are "
                 "touched, [rsp-0x80]..[rsp+0x10] (the SSSE3 "
                 "form's frame is 0x38 bytes, the AVX form's "
                 "0x68, the AVX2 form has no frame at all)",
        "branches": branches,
        "input": {
            "record_pointer": "rdi",
            "record_row_loads": [
                {"site": s, "disp": d} for s, d in row_loads],
            "bytes_read": "0x00..0x30 of the record (three "
                          "16-byte rows at +0x00/+0x10/+0x20); "
                          "bytes 0x30.. of the record are "
                          "never read",
            "counter_load": counter_load[0],
            "counter": "the 64-bit word at [rdi+0x20]; variants "
                       "+0/+1/+2/+3 built at "
                       + ", ".join(counter_leas)
                       + " -- each variant row is the loaded "
                         "counter/nonce row with its first two "
                         "dwords replaced by the variant counter "
                         "(pinsrd $0 with the lea result's low "
                         "dword, pinsrd $1 with its shr 0x20 "
                         "high dword), one row per block; this "
                         "is the construction the AVX form uses "
                         "(vpinsrd), legacy-encoded, where the "
                         "SSSE3 form builds its rows with movd "
                         "and shuffle/or merging (its body "
                         "contains no pinsrd at all)",
        },
        "round_count_gate": {
            "test_site": hx(gate.va),
            "zero_target": hx(ZERO_PATH),
            "parameter": "esi = iterations of the round loop; "
                         "each iteration runs two double rounds "
                         "(four ChaCha rounds)",
        },
        "constants": [refs[va] for va in sorted(refs)],
        "round_loop": {
            "head": hx(LOOP_HEAD),
            "back_edge": hx(LOOP_BACK),
            "decrement_site": hx(dec.va),
            "insns": len(loop_insns),
            "rotations": census,
            "note": "the census equals the F2 (SSSE3) and AVX "
                    "loop censuses on every count; the AVX2 "
                    "form's loop census is exactly half of it "
                    "at twice the width",
        },
        "zero_round_path": {
            "entry": hx(ZERO_PATH),
            "doubled_sigma_load": hx(zero_first.va),
            "note": "with esi == 0 no round runs: the constant "
                    "rows are loaded with the doubled sigma at "
                    "0x456c50 (each sigma dword doubled), as in "
                    "the SSSE3 and AVX forms, so the shared "
                    "epilogue's adds produce exactly initial "
                    "+ initial",
        },
        "pre_merge_sigma_adds": pre_merge,
        "epilogue": epilogue,
        "stack": stack,
        "encoding": {
            "vex_prefixed_insns": vex,
            "ymm_insns": len(ymm_insns),
            "vector_width_bits": 128,
            "vzeroupper_site": None,
            "pshufb_insns": len(pshufb_sites),
            "pinsrd_insns": sum(
                1 for i in insns
                if base_mnemonic(i.mnemonic) == "pinsrd"),
            "note": "every instruction is legacy-encoded (no "
                    "VEX prefix anywhere, no ymm operand, no "
                    "vzeroupper), as in the SSSE3 form; what "
                    "separates this form from it is the "
                    "instruction floor: pshufb (SSSE3) for the "
                    "rotate-by-8 step and pinsrd (SSE4.1) for "
                    "the counter construction -- one feature "
                    "step above the SSSE3 form's floor, and "
                    "the dispatcher tests 0x400 after 0x4000 "
                    "and before bit 9",
        },
    }



def trace_form_contract(data, secs, insns, body, sha256, insns_n,
                        loop_head, loop_back, merge, writeback,
                        ff_adds, expected_census):
    """Re-derive a comparison form's shared contract points so
    the comparison is computed, not quoted."""
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    if type(insns) not in (list, tuple):
        raise ValueError("insns must be an exact list or tuple")
    if type(body) is bool or type(body) is float or (isinstance(body, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(body) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("body must be exact")
    if type(sha256) is bool or type(sha256) is float or (isinstance(sha256, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(sha256) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("sha256 must be exact")
    if type(insns_n) is bool or type(insns_n) is float or (isinstance(insns_n, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(insns_n) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("insns_n must be exact")
    if type(loop_head) is bool or type(loop_head) is float or (isinstance(loop_head, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(loop_head) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("loop_head must be exact")
    if type(loop_back) is bool or type(loop_back) is float or (isinstance(loop_back, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(loop_back) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("loop_back must be exact")
    if type(merge) is bool or type(merge) is float or (isinstance(merge, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(merge) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("merge must be exact")
    if type(writeback) is bool or type(writeback) is float or (isinstance(writeback, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(writeback) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("writeback must be exact")
    if type(ff_adds) is bool or type(ff_adds) is float or (isinstance(ff_adds, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ff_adds) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("ff_adds must be exact")
    if type(expected_census) is bool or type(expected_census) is float or (isinstance(expected_census, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(expected_census) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("expected_census must be exact")
    digest = body_sha256(data, secs, body[0], body[1])
    if digest != sha256:
        raise ValueError(f"comparison body {body[0]:#x} hash mismatch")
    if len(insns) != insns_n:
        raise ValueError(
            f"comparison body {body[0]:#x} insn count changed")
    _loop, census = loop_census(insns, loop_head, loop_back)
    if census != expected_census:
        raise ValueError(f"comparison loop census changed: {census}")
    epilogue = epilogue_contract(insns, merge)
    if epilogue["counter_writeback_site"] != hx(writeback) \
            or epilogue["feed_forward_adds"] != ff_adds:
        raise ValueError(f"comparison epilogue changed: {epilogue}")
    return {
        "body": f"{hx(body[0])}..{hx(body[1])}",
        "bytes": body[1] - body[0],
        "insns": len(insns),
        "sha256": digest,
        "round_loop": {"head": hx(loop_head),
                       "back_edge": hx(loop_back),
                       "insns": sum(1 for i in insns
                                    if loop_head <= i.va <= loop_back),
                       "rotations": census},
        "epilogue": epilogue,
        "vex_prefixed_insns": sum(
            1 for i in insns if i.mnemonic.startswith("v")),
        "ymm_operands": sum(1 for i in insns if "ymm" in i.text),
        "pinsrd_insns": sum(
            1 for i in insns if base_mnemonic(i.mnemonic) == "pinsrd"),
        "movd_insns": sum(
            1 for i in insns if base_mnemonic(i.mnemonic) == "movd"),
        "stack": stack_summary(insns, loop_head, loop_back),
    }


# ---------------------------------------------------------- dispatcher


def dispatcher_analysis(insns):
    if type(insns) not in (list, tuple):
        raise ValueError("insns must be an exact list or tuple")
    by_va = {i.va: i for i in insns}
    slot_load = by_va.get(0x5BBA80D)
    if slot_load is None or slot_load.comment_target() != 0x64DFA60:
        raise ValueError("dispatcher feature-slot load changed")

    def test_sites(imm):
        return [hx(i.va) for i in insns if i.mnemonic == "test"
                and split_operands(i.operands)
                and parse_operand(split_operands(i.operands)[1])
                == ("imm", imm)]

    sites_4000 = test_sites(0x4000)
    if sites_4000 != [hx(0x5BBA835), hx(0x5BBAFAD)]:
        raise ValueError(f"dispatcher 0x4000 tests changed: {sites_4000}")
    sites_400 = test_sites(0x400)
    if sites_400 != [hx(0x5BBA84C), hx(0x5BBAFE0)]:
        raise ValueError(f"dispatcher 0x400 tests changed: {sites_400}")
    sites_200 = test_sites(0x200)
    if sites_200 != [hx(0x5BBA863), hx(0x5BBB013)]:
        raise ValueError(f"dispatcher bit-9 tests changed: {sites_200}")
    exits = []
    for i in insns:
        if i.mnemonic == "jmp":
            target = branch_target(i)
            if target is not None \
                    and DISPATCHER[0] <= target < DISPATCHER[1]:
                continue
            exits.append({"site": hx(i.va), "target": hx(target)})
    expected_exits = [
        {"site": hx(0x5BBAF92), "target": hx(SIGN_BODY[0])},
        {"site": hx(0x5BBAFC5), "target": hx(AVX_BODY[0])},
        {"site": hx(EXIT_JUMP), "target": hx(BODY[0])},
        {"site": hx(0x5BBB02B), "target": hx(F2_BODY[0])},
    ]
    if exits != expected_exits:
        raise ValueError(f"dispatcher exits changed: {exits}")
    block = [by_va[va] for va in
             (0x5BBAFEB, 0x5BBAFF2, 0x5BBAFF3, 0x5BBAFF5,
              0x5BBAFF7, EXIT_JUMP)]
    if [i.mnemonic for i in block] != \
            ["add", "pop", "pop", "pop", "pop", "jmp"]:
        raise ValueError("0x400 exit block changed")
    return {
        "body": f"{hx(DISPATCHER[0])}..{hx(DISPATCHER[1])}",
        "feature_slot": "0x64dfa60",
        "feature_slot_load": hx(slot_load.va),
        "bit_tests": {
            "0x4000": sites_4000,
            "0x400": sites_400,
            "0x200_bit9": sites_200,
        },
        "exits": exits,
        "exit_400": {
            "block": hx(0x5BBAFEB),
            "shape": "add rsp,0xa8; pop rbx; pop r14; pop r15; "
                     "pop rbp; jmp -- the dispatcher's frame is "
                     "fully unwound before the jump, so the "
                     "0x400-exit body is entered with the "
                     "caller's own arguments (rdi, esi, rdx) "
                     "and its ret returns straight to the "
                     "dispatcher's caller",
            "jump_site": hx(EXIT_JUMP),
            "target": hx(BODY[0]),
        },
    }


# ---------------------------------------------------------------- census


def direct_transfer_census(data, secs, snapshot, ranges, target):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_path_or_text(snapshot, "snapshot")
    if type(ranges) not in (list, tuple):
        raise ValueError("ranges must be an exact list or tuple")
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    text_sec = next(s for s in secs if s["name"] == ".text")
    blob = data[text_sec["offset"]:text_sec["offset"] + text_sec["size"]]
    base = text_sec["address"]
    raw = {"call": [], "jmp": []}
    for m in re.finditer(rb"[\xe8\xe9]", blob):
        i = m.start()
        if i + 5 > len(blob):
            continue
        rel = struct.unpack_from("<i", blob, i + 1)[0]
        va = base + i
        if va + 5 + rel == target:
            raw["call" if blob[i] == 0xE8 else "jmp"].append(va)
    fde_of = {}
    for lo, hi in ranges:
        for va in raw["call"] + raw["jmp"]:
            if lo <= va < hi:
                fde_of[va] = (lo, hi)
    validated = {"call": [], "jmp": []}
    dis_cache = {}
    for kind in ("call", "jmp"):
        for va in raw[kind]:
            fde = fde_of.get(va)
            if fde is None:
                raise ValueError(
                    f"direct transfer candidate {va:#x} is in no FDE")
            if fde not in dis_cache:
                _t, dinsns = disassemble(snapshot, fde[0], fde[1])
                dis_cache[fde] = {i.va: i for i in dinsns}
            insn = dis_cache[fde].get(va)
            if insn is None or insn.mnemonic != kind:
                continue
            ops = split_operands(insn.operands)
            tgt = parse_operand(ops[0]) if ops else ("other", None)
            if tgt[0] == "addr" and tgt[1] == target:
                validated[kind].append(va)
    return {kind: [hx(v) for v in sorted(set(sites))]
            for kind, sites in validated.items()}


# ---------------------------------------------------------------- analysis


def analyse(data):
    _exact_image_data(data, "data")
    _exact_tables()
    secs = sections(data)
    if body_sha256(data, secs, BODY[0], BODY[1]) != BODY_SHA256:
        raise ValueError("traced body hash mismatch")

    with tempfile.TemporaryDirectory() as td:
        snapshot = Path(td) / "hl-node"
        snapshot.write_bytes(data)
        ranges, frame_lines = readelf_frames(snapshot)
        if len(ranges) != EXPECTED_FDE_COUNT:
            raise ValueError(
                f"FDE count changed: {len(ranges)} != {EXPECTED_FDE_COUNT}")
        fde_set = set(ranges)
        for fde in (BODY, F2_BODY, AVX_BODY, SIGN_BODY, DISPATCHER):
            if fde not in fde_set:
                raise ValueError(f"{fde} is not an FDE range")

        targets_text, insns = disassemble(snapshot, BODY[0], BODY[1])
        if len(insns) != BODY_INSNS:
            raise ValueError("traced body insn count changed")
        trace = trace_body(data, secs, insns)

        _f2_text, f2_insns = disassemble(snapshot, F2_BODY[0], F2_BODY[1])
        f2 = trace_form_contract(
            data, secs, f2_insns, F2_BODY, F2_SHA256, F2_INSNS,
            0x5BBA230, 0x5BBA693, 0x5BBA6FD, 0x5BBA72F, 12,
            EXPECTED_LOOP_CENSUS)

        _avx_text, avx_insns = disassemble(
            snapshot, AVX_BODY[0], AVX_BODY[1])
        avx = trace_form_contract(
            data, secs, avx_insns, AVX_BODY, AVX_SHA256, AVX_INSNS,
            0x5BBB100, 0x5BBB4AD, 0x5BBB55B, 0x5BBB572, 12,
            EXPECTED_LOOP_CENSUS)

        _sign_text, sign_insns = disassemble(
            snapshot, SIGN_BODY[0], SIGN_BODY[1])
        sign = trace_form_contract(
            data, secs, sign_insns, SIGN_BODY, SIGN_SHA256, SIGN_INSNS,
            0x5BBB6D0, 0x5BBB85F, 0x5BBB892, 0x5BBB8A9, 16,
            SIGN_LOOP_CENSUS)

        dispatcher_text, dinsns = disassemble(
            snapshot, DISPATCHER[0], DISPATCHER[1])
        dispatcher = dispatcher_analysis(dinsns)

        census = direct_transfer_census(data, secs, snapshot,
                                        ranges, BODY[0])
        if census != {"call": [], "jmp": [hx(EXIT_JUMP)]}:
            raise ValueError(
                f"direct transfer census changed: {census}")

        frames_rows = []
        for key in sorted({BODY, F2_BODY, AVX_BODY, SIGN_BODY,
                           DISPATCHER}):
            if key in frame_lines:
                frames_rows.append(frame_lines[key])
        frames_text = "\n".join(frames_rows) + "\n"

    records = {
        "target_sha256": SHA256,
        "target_size": SIZE,
        "tip_packet": "RE-002-node115-dispatcher-sign-exit",
        "question": "trace the dispatcher 0x5bba800's 0x400-exit "
                    "body at 0x5bb9a60..0x5bba11a and name its "
                    "operation: whether it is a fourth form of "
                    "the same ChaCha block function, and how its "
                    "counter/output contract compares to the "
                    "SSSE3 (F2), AVX (0x4000-exit) and AVX2 "
                    "(sign-exit) forms",
        "trace": trace,
        "comparison_f2": f2,
        "comparison_avx": avx,
        "comparison_sign": sign,
        "comparison": {
            "verdict": "same-operation-sse41-form",
            "same": [
                "input: bytes 0x00..0x30 of the record at rdi "
                "(three 16-byte rows at +0x00/+0x10 and the "
                "counter/nonce row at +0x20); the counter is "
                "the 64-bit word at [rdi+0x20], with "
                "+0/+1/+2/+3 variant rows, one per block",
                "round-count contract: esi counts round-loop "
                "iterations, each running two double rounds; "
                "esi == 0 takes a zero-round path and the "
                "output is exactly initial + initial",
                "round loop: the ChaCha quarter-round network "
                "-- the rotation census equals the F2/AVX "
                "census on every count (32 paddd, 32 pxor, "
                "16 pshufb, rotations 16/12/8/7 at 8 each, "
                "pshufd lane rotations 0x39/0x4e/0x93 at "
                "8/8/4); the AVX2 form's census is exactly "
                "half of it at twice the width",
                "feed-forward: worked rows are added to the "
                "initial rows -- the four constant-row sigma "
                "adds just before the merge and twelve in the "
                "shared epilogue, the F2/AVX arrangement (the "
                "AVX2 form keeps all sixteen in its epilogue) "
                "-- and stored as 16 vector stores covering "
                "256 bytes at rdx (four 64-byte blocks)",
                "counter/output contract: the counter word at "
                "[rdi+0x20] is stored back advanced by 4, and "
                "256 bytes -- four 64-byte ChaCha blocks for "
                "counters c, c+1, c+2, c+3 -- are stored to "
                "rdx; no return value",
                "constants: the same four 16-byte constants "
                "with the same reference pattern as the "
                "SSSE3/AVX forms -- sigma at 0x4519c0 twice, "
                "rotate-by-8 mask at 0x4531c0 twice, swap mask "
                "at 0x452ec0 once, doubled sigma at 0x456c50 "
                "once (the zero-round path)",
                "structure: no calls, exactly three branches, "
                "all internal, and a single ret",
            ],
            "different": [
                "instruction floor: this form is legacy-encoded "
                "like the SSSE3 form (no VEX prefix, no ymm "
                "operand, no vzeroupper) but its counter "
                "construction uses pinsrd (SSE4.1) -- measured "
                "pinsrd-family counts across the four bodies: "
                "SSSE3 form 0 (it builds its rows with movd "
                "and shuffle/or merging), this form 8 pinsrd, "
                "AVX form 8 vpinsrd, AVX2 form 8 vpinsrd -- so "
                "the form's floor is SSSE3 (pshufb) plus "
                "SSE4.1 (pinsrd), one feature step above the "
                "SSSE3 form's; the dispatcher tests 0x400 "
                "after 0x4000 and before bit 9",
                "size: 1,722 bytes / 324 instructions against "
                "the SSSE3 form's 1,758 bytes / 340, the AVX "
                "form's 1,530 / 301 and the AVX2 form's "
                "868 / 173; the round loop is 214 instructions "
                "against 217, 189 and 84",
                "frame and stack: a 0x28-byte frame against "
                "0x38 (SSSE3), 0x68 (AVX) and none (AVX2); ten "
                "rsp-relative slots ([rsp-0x80]..[rsp+0x10]) "
                "of which the four lowest are working slots "
                "loaded and stored inside the loop (22 of the "
                "body's 45 stack accesses fall in the loop) "
                "-- the SSSE3 form (11 slots, 24 in-loop "
                "accesses) and the AVX form (14 slots, 34) "
                "share this stack-resident pattern, and only "
                "the AVX2 form keeps its state in registers "
                "(a single red-zone slot, no in-loop access)",
                "zero-round path: loads the doubled sigma at "
                "0x456c50, as in the SSSE3 and AVX forms; the "
                "AVX2 form instead loads its two-lane sigma "
                "constant and never references the doubled "
                "sigma",
            ],
        },
        "dispatcher": dispatcher,
        "direct_transfers": {
            "validated_direct_calls": census["call"],
            "validated_direct_jumps": census["jmp"],
            "note": "every E8/E9 byte hit in .text was validated "
                    "against its containing FDE's disassembly; "
                    "the sole direct transfer to the traced body "
                    "is the dispatcher's 0x400 exit jump at "
                    "0x5bbaff8, and there is no call",
        },
        "operation": {
            "name": "ChaCha block function (SSE4.1 / "
                    "legacy-encoded form): four blocks in "
                    "parallel with feed-forward, the state's "
                    "64-bit counter advanced by 4",
            "contract": "input rdi = a state record of which "
                        "bytes 0x00..0x30 are read (key rows at "
                        "+0x00/+0x10 and the counter/nonce row "
                        "at +0x20, whose first 64-bit word is "
                        "the counter); esi = round-loop "
                        "iterations (two double rounds each); "
                        "output rdx receives 256 bytes -- four "
                        "64-byte ChaCha blocks for counters "
                        "c, c+1, c+2, c+3, each the sum of its "
                        "worked state and its initial state -- "
                        "and the counter word at [rdi+0x20] is "
                        "stored back advanced by 4; no return "
                        "value.  The contract is identical to "
                        "the SSSE3 form at 0x5bba120, the AVX "
                        "form at 0x5bbb030 and the AVX2 form at "
                        "0x5bbb630 in every observable respect",
            "evidence": [
                "the body's round constants are the ChaCha "
                "constants, the same four 16-byte constants "
                "the SSSE3/AVX forms read: the ASCII string "
                "\"expand 32-byte k\" (the sigma row) at "
                "0x4519c0, its exact per-word double at "
                "0x456c50, the rotate-by-8 pshufb mask at "
                "0x4531c0 and the swap mask at 0x452ec0",
                "the round loop is the ChaCha quarter-round "
                "network on 32-bit words: paddd/pxor with "
                "rotations 16 (pshuflw/pshufhw 0xb1 word "
                "swaps), 12 (psrld 0x14 / pslld 0xc), 8 "
                "(pshufb through the byte-rotation mask at "
                "0x4531c0) and 7 (psrld 0x19 / pslld 0x7), "
                "with pshufd 0x39/0x4e/0x93 lane rotations "
                "for the diagonal rounds -- its census "
                "equals the SSSE3/AVX census on every count",
                "the entry builds four counter rows from the "
                "64-bit counter at [rdi+0x20] (+0/+1/+2/+3) "
                "with lea/pinsrd groups -- four blocks worked "
                "in lockstep, one counter step apart",
                "the epilogue is the ChaCha feed-forward: "
                "worked rows are added to the initial rows "
                "(four sigma adds before the merge, twelve "
                "in the epilogue) and stored as 16 vector "
                "stores covering 256 bytes, and the counter "
                "row is stored back at [rdi+0x20] with the "
                "counter advanced by 4",
                "the reduced/other-operation hypotheses fail "
                "on the census: the loop performs the full "
                "quarter-round network at the full 128-bit "
                "width with the family's exact rotation "
                "counts -- only the encoding and the "
                "counter construction differ from the SSSE3 "
                "form, and only the encoding differs from "
                "the AVX form's construction",
            ],
        },
        "summary": {
            "bodies_traced": 1,
            "comparison_bodies_retraced": 3,
            "verdict": "same-operation-sse41-form",
            "fourth_form": True,
            "wider_vector": False,
            "reduced_form": False,
            "direct_calls": 0,
            "direct_jumps": 1,
        },
        "captured_code_executed": False,
    }
    return records, frames_text, targets_text, dispatcher_text


def authenticate(data):
    _exact_image_data(data, "data")
    _exact_tables()
    if len(data) != SIZE or hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("input is not the pinned node #115 capture")


def generate(binary, output):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    data = Path(binary).read_bytes()
    authenticate(data)
    records, frames_text, targets_text, dispatcher_text = analyse(data)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    (output / "records.json").write_text(
        json.dumps(records, indent=2) + "\n", encoding="utf-8")
    (output / "frames.txt").write_text(frames_text, encoding="utf-8")
    (output / "targets.objdump.txt").write_text(
        targets_text, encoding="utf-8")
    (output / "dispatcher.objdump.txt").write_text(
        dispatcher_text, encoding="utf-8")
    return records


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default=str(TARGET))
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    generate(args.binary, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
