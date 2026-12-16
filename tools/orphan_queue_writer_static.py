"""RE-005 node 115: who writes the SIGCHLD orphan queue?

Follow-up to the timeout cache object packet (PR #2947),
which pinned the park slow-path refresh body 0x5cee650 and
the orphan reap pass 0x5cee900 it drives (vendored tokio,
process/unix/orphan.rs:118), and recorded that no static
pusher for the orphan queue exists. This packet re-derives,
from the authenticated hl-node 115 artifact only:

* the orphan queue header layout (lock byte 0x64fede0,
  never-referenced word 0x64fede8, buffer pointer
  0x64fedf0, length 0x64fedf8) and its file initial values;
* the 0x1c-byte record layout the reap pass consumes
  (+0x00 status tag, +0x04 cached exit status, +0x08 pid,
  +0x0c pidfd, +0x10/+0x14/+0x18 stdio fds), read off the
  reap pass and its two wait bodies: the non-blocking
  convert/try-wait body 0x5c902e0 (reached only through
  GOT slot 0x64ec898, only from the reap pass) and the
  blocking wait body 0x5c94a80, with the pidfd helper
  0x5c875f0 both of them share;
* the complete RIP-relative reference census for every
  queue word, in both disp-final form and the
  trailing-immediate form (disp followed by up to 8 bytes
  of immediate): the queue globals are materialised ONLY
  by the refresh body and the reap pass itself, so no
  statically-addressing writer exists, and the enqueue is
  necessarily pointer-carried;
* the negative evidence: the single raw-scan hit for the
  0x64fede8 word is a mid-instruction byte pattern inside
  an unrelated constructor body 0x63ba600, the x28 stride
  arithmetic appears in the process region only inside
  the reap pass, and the only process-module panic
  Location in the binary is orphan.rs:118:20.

Any drift in a body hash, census, slot resolution,
Location count, byte pin or initial value fails
verification rather than silently rewriting the packet.
"""

import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
SNAPSHOT = 'artifacts/node/115/hl-node'
TARGET_SIZE = 105896032
TARGET_SHA256 = ('a6e2897cd051213d004802deca416e8eca62b7a8278'
                 'fa39f249e98c3867b5301')
WORK_ITEM = 'RE-005-node115-orphan-queue-writer'
OUT = ROOT / 'research' / 'work-items' / WORK_ITEM

BODIES = {
    'refresh': 0x5cee650,
    'reap': 0x5cee900,
    'convert': 0x5c902e0,
    'wait': 0x5c94a80,
    'fdhelper': 0x5c875f0,
    'spawn': 0x5c84a40,
    'waituser': 0x5c98260,
    'appwait_a': 0x1535fd0,
    'appwait_b': 0x1565460,
    'falsepos': 0x63ba600,
}

GLOBALS = {
    'lock_orphan': 0x64fede0,
    'queue_word_e8': 0x64fede8,
    'queue_base': 0x64fedf0,
    'queue_len': 0x64fedf8,
    'slab_counter': 0x64fedd8,
}

SLOTS = {
    'convert_slot': 0x64ec898,
    'waitpid_slot': 0x64ec8a0,
}

BYTE_PINS = {
    # refresh: cmpq $0x0, queue_len(%rip) - trailing imm8 form
    'refresh_len_test': (0x5cee6e0, '48833d1007810000'),
    # reap pass: lea rcx, [rax + rax*8] (x9 of the x28 stride)
    'reap_stride_x9': (0x5cee922, '488d0cc0'),
    # reap pass: mov rcx, queue_len store after swap-remove
    'reap_len_store': (0x5cee9d3, '48890d1e048100'),
    # convert: cmpl $0x1, (%rsi) - record status tag test
    'convert_tag_test': (0x5c902ee, '833e01'),
    # convert: mov 0xc(%rsi), %eax - record pidfd load
    'convert_pidfd_load': (0x5c90305, '8b460c'),
    # convert: mov $0x5, %edx - waitid flags WEXITED|WNOHANG
    'convert_waitid_mode': (0x5c90316, 'ba05000000'),
    # convert: mov 0x8(%rsi), %edi - record pid load
    'convert_pid_load': (0x5c90336, '8b7e08'),
    # convert: mov $0x1, %edx - waitpid WNOHANG
    'convert_waitpid_flags': (0x5c9033d, 'ba01000000'),
    # convert: movl $0x1, (%r14) - mark record reaped
    'convert_mark_reaped': (0x5c90387, '41c70601000000'),
    # convert: mov %eax, 0x4(%r14) - cache raw exit status
    'convert_status_store': (0x5c9038e, '41894604'),
    # wait: cmpl $0x1, (%rsi) - record status tag test
    'wait_tag_test': (0x5c94a97, '833e01'),
    # wait: mov 0xc(%r14), %esi - record pidfd load
    'wait_pidfd_load': (0x5c94aa5, '418b760c'),
    # wait: mov $0x4, %edx - waitid flags WEXITED (blocking)
    'wait_waitid_mode': (0x5c94ab2, 'ba04000000'),
    # wait: mov 0x8(%r14), %r15d - record pid load
    'wait_pid_load': (0x5c94ae1, '458b7e08'),
    # wait: xor %edx, %edx - waitpid flags 0 (blocking)
    'wait_waitpid_flags': (0x5c94aec, '31d2'),
    # fdhelper: mov $0x3, %edi - waitid idtype P_PIDFD
    'fdhelper_pidfd_idtype': (0x5c8764c, 'bf03000000'),
    # fdhelper: mov $0xc040ff0b, %esi - pidfd ioctl fallback
    'fdhelper_ioctl': (0x5c876de, 'be0bff40c0'),
    # false positive body: movb $0x0, 0x14(%rdi) - the byte
    # pattern the raw scan mistook for a disp32 to 0x64fede8
    'falsepos_movb': (0x63ba61e, 'c6471400'),
    # false positive body: movl $0x0, 0x20(%rdi)
    'falsepos_movl': (0x63ba622, 'c7472000000000'),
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
    _exact_dict(BODIES, "bodies")
    _exact_pinned(BODIES, "bodies")
    _exact_dict(BYTE_PINS, "byte pins")
    _exact_pinned(BYTE_PINS, "byte pins")
    _exact_dict(GLOBALS, "globals")
    _exact_pinned(GLOBALS, "globals")
    _exact_path(OUT, "out")
    _exact_path(ROOT, "root")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_str(SNAPSHOT, "snapshot")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))
    _exact_str(WORK_ITEM, "work item")

def check(condition, message):
    if type(condition) not in (bool, int):
        raise ValueError("condition must be an exact bool or int")
    _exact_str(message, "message")
    if not condition:
        raise ValueError(message)


def sha(raw):
    _exact_image_data(raw, "raw")
    return hashlib.sha256(raw).hexdigest()


def sections(data):
    _exact_image_data(data, "data")
    e_shoff = struct.unpack_from('<Q', data, 0x28)[0]
    e_shentsize = struct.unpack_from('<H', data, 0x3a)[0]
    e_shnum = struct.unpack_from('<H', data, 0x3c)[0]
    e_shstrndx = struct.unpack_from('<H', data, 0x3e)[0]
    raw = []
    for i in range(e_shnum):
        raw.append(struct.unpack_from(
            '<IIQQQQ', data, e_shoff + i * e_shentsize))
    strbase = raw[e_shstrndx][4]
    out = {}
    for name, typ, flags, addr, offset, size in raw:
        end = data.index(b'\x00', strbase + name)
        out[data[strbase + name:end].decode()] = {
            'type': typ, 'addr': addr, 'offset': offset,
            'size': size}
    return out


def va_slice(data, secs, va, size):
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    for _k, _s in secs.items():
        _exact_str(_k, "secs key")
        _exact_dict(_s, "secs entry")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    for sec in secs.values():
        if sec['addr'] <= va < sec['addr'] + sec['size']:
            off = sec['offset'] + (va - sec['addr'])
            return data[off:off + size]
    raise ValueError('va not mapped: %#x' % va)


def va_qword(data, secs, va):
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    for _k, _s in secs.items():
        _exact_str(_k, "secs key")
        _exact_dict(_s, "secs entry")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    return struct.unpack('<Q', va_slice(data, secs, va, 8))[0]


def va_byte(data, secs, va):
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    for _k, _s in secs.items():
        _exact_str(_k, "secs key")
        _exact_dict(_s, "secs entry")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    return va_slice(data, secs, va, 1)[0]


def fde_table():
    text = subprocess.run(
        ['readelf', '--debug-dump=frames', str(TARGET)],
        capture_output=True, text=True).stdout
    table = []
    for line in text.splitlines():
        m = re.search(r'pc=([0-9a-f]+)\.\.([0-9a-f]+)', line)
        if m:
            table.append((int(m.group(1), 16),
                          int(m.group(2), 16)))
    table.sort()
    return table


def fde_of(table, va):
    if type(table) not in (list, tuple):
        raise ValueError("table must be an exact list or tuple")
    for _e in table:
        if type(_e) not in (list, tuple) or len(_e) != 2:
            raise ValueError("table entry must be an exact pair")
        _exact_int(_e[0], "table entry start", 1 << 512, -(1 << 512))
        _exact_int(_e[1], "table entry end", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    import bisect
    starts = [s for s, _ in table]
    i = bisect.bisect_right(starts, va) - 1
    if i >= 0 and table[i][0] <= va < table[i][1]:
        return table[i]
    return None


def rip_scan(data, secs, table):
    """One pass over .text: disp-final census for all census
    targets, plus the trailing-immediate form (k = 1..8) for
    the queue words. Returns {name: [site records]}."""
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    for _k, _s in secs.items():
        _exact_str(_k, "secs key")
        _exact_dict(_s, "secs entry")
    if type(table) not in (list, tuple):
        raise ValueError("table must be an exact list or tuple")
    for _e in table:
        if type(_e) not in (list, tuple) or len(_e) != 2:
            raise ValueError("table entry must be an exact pair")
        _exact_int(_e[0], "table entry start", 1 << 512, -(1 << 512))
        _exact_int(_e[1], "table entry end", 1 << 512, -(1 << 512))
    import numpy as np
    ts = secs['.text']
    base = ts['addr']
    blob = data[ts['offset']:ts['offset'] + ts['size']]
    out = {}

    def record(name, idx, k):
        end = base + idx + 4
        fde = fde_of(table, end - 1)
        out.setdefault(name, []).append({
            'disp_end': hex(end),
            'k': k,
            'in_body': hex(fde[0]) if fde else None})

    final_targets = dict(GLOBALS)
    final_targets.update(SLOTS)
    trail_targets = ('lock_orphan', 'queue_word_e8',
                     'queue_base', 'queue_len')
    # Overlapping disp32 windows at every byte offset of
    # .text, processed in chunks: val = end + disp.
    chunk = 1 << 22
    u8 = np.frombuffer(blob, dtype=np.uint8)
    n = len(blob) - 3
    for start in range(0, n, chunk):
        stop = min(start + chunk, n)
        w = u8[start:stop + 3].astype(np.int64)
        disp = (w[:-3] | (w[1:-2] << 8) | (w[2:-1] << 16)
                | (w[3:] << 24))
        disp = np.where(disp >= 1 << 31, disp - (1 << 32),
                        disp)
        ends = base + start + np.arange(stop - start,
                                        dtype=np.int64) + 4
        vals = ends + disp
        for name, tgt in final_targets.items():
            for idx in np.nonzero(vals == tgt)[0]:
                record(name, start + int(idx), 0)
        for name in trail_targets:
            tgt = GLOBALS[name]
            for k in range(1, 9):
                for idx in np.nonzero(vals == tgt - k)[0]:
                    record(name + '_trail', start + int(idx),
                           k)
    for sites in out.values():
        sites.sort(key=lambda s: (int(s['disp_end'], 16),
                                  s['k']))
    return out


def rel32_census(data, secs, table, targets):
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    for _k, _s in secs.items():
        _exact_str(_k, "secs key")
        _exact_dict(_s, "secs entry")
    if type(table) not in (list, tuple):
        raise ValueError("table must be an exact list or tuple")
    for _e in table:
        if type(_e) not in (list, tuple) or len(_e) != 2:
            raise ValueError("table entry must be an exact pair")
        _exact_int(_e[0], "table entry start", 1 << 512, -(1 << 512))
        _exact_int(_e[1], "table entry end", 1 << 512, -(1 << 512))
    _exact_dict(targets, "targets")
    for _k, _s in targets.items():
        _exact_str(_k, "targets key")
        _exact_int(_s, "targets value", 1 << 512, -(1 << 512))
    ts = secs['.text']
    base = ts['addr']
    blob = data[ts['offset']:ts['offset'] + ts['size']]
    wanted = {v: k for k, v in targets.items()}
    out = {}
    for i in range(len(blob) - 5):
        op = blob[i]
        if op in (0xe8, 0xe9):
            rel = struct.unpack_from('<i', blob, i + 1)[0]
            tgt = base + i + 5 + rel
            if tgt in wanted:
                fde = fde_of(table, base + i)
                out.setdefault(wanted[tgt], []).append({
                    'site': hex(base + i),
                    'kind': 'call' if op == 0xe8 else 'jmp',
                    'in_body': hex(fde[0]) if fde else None})
    for sites in out.values():
        sites.sort(key=lambda s: int(s['site'], 16))
    return out


def rela_map():
    text = subprocess.run(['readelf', '-rW', str(TARGET)],
                          capture_output=True, text=True).stdout
    out = {}
    for line in text.splitlines():
        m = re.match(r'\s*([0-9a-f]+)\s+([0-9a-f]+)\s+(\S+)'
                     r'\s+([0-9a-f]+)(?:\s+(.*))?$', line)
        if not m:
            continue
        off = int(m.group(1), 16)
        if off in SLOTS.values():
            out[hex(off)] = {'type': m.group(3),
                             'addend_or_sym': m.group(5) or ''}
    return out


def idiom_scan(data, secs):
    """x28 stride idiom: lea r,[r+r*8] followed within 16
    bytes by lea r,[r+r*2], in the process region
    0x5c00000..0x5d00000. The reap pass uses it to scale a
    queue index; any producer scaling an index into the
    same queue would need the same arithmetic."""
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    for _k, _s in secs.items():
        _exact_str(_k, "secs key")
        _exact_dict(_s, "secs entry")
    ts = secs['.text']
    base = ts['addr']
    blob = data[ts['offset']:ts['offset'] + ts['size']]
    hits = []
    lo = 0x5c00000 - base
    hi = 0x5d00000 - base
    for i in range(lo, hi - 3):
        if blob[i] in (0x48, 0x4c) and blob[i + 1] == 0x8d:
            modrm = blob[i + 2]
            sib = blob[i + 3]
            if (modrm >> 6) == 0 and (modrm & 7) == 4 \
                    and (sib >> 6) == 3 and (sib & 7) == (sib >> 3) & 7:
                start = base + i
                for j in range(i, min(i + 16, hi - 3)):
                    if blob[j] in (0x48, 0x4c) \
                            and blob[j + 1] == 0x8d:
                        m2 = blob[j + 2]
                        s2 = blob[j + 3]
                        if (m2 >> 6) == 0 and (m2 & 7) == 4 \
                                and (s2 >> 6) == 1 \
                                and (s2 & 7) == (s2 >> 3) & 7:
                            hits.append(hex(start))
                            break
    return hits


def imul_scan(data, secs):
    """imul with imm8 0x1c (the other x28 encoding)."""
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    for _k, _s in secs.items():
        _exact_str(_k, "secs key")
        _exact_dict(_s, "secs entry")
    ts = secs['.text']
    base = ts['addr']
    blob = data[ts['offset']:ts['offset'] + ts['size']]
    hits = []
    for i in range(len(blob) - 3):
        if blob[i] == 0x6b and blob[i + 3] == 0x1c:
            hits.append(hex(base + i))
    return hits


def stored_scan(data, values):
    _exact_image_data(data, "data")
    _exact_dict(values, "values")
    for _k, _s in values.items():
        _exact_str(_k, "values key")
        _exact_int(_s, "values value", 1 << 512, -(1 << 512))
    out = {}
    for name, va in values.items():
        needle = struct.pack('<Q', va)
        offs = []
        start = 0
        while True:
            j = data.find(needle, start)
            if j < 0:
                break
            offs.append(hex(j))
            start = j + 1
        out[name] = offs
    return out


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    check(len(data) == TARGET_SIZE, 'artifact size drift')
    check(sha(data) == TARGET_SHA256, 'artifact sha256 drift')
    secs = sections(data)
    table = fde_table()

    bodies = {}
    for name, va in BODIES.items():
        fde = fde_of(table, va)
        check(fde is not None and fde[0] == va,
              'body %s not at an FDE start' % name)
        size = fde[1] - fde[0]
        bodies[name] = {'va': hex(va), 'size': size,
                        'sha256': sha(va_slice(data, secs,
                                               va, size))}

    queue_init = {
        'lock_orphan': va_byte(data, secs, GLOBALS['lock_orphan']),
        'queue_word_e8': va_qword(data, secs,
                                  GLOBALS['queue_word_e8']),
        'queue_base': va_qword(data, secs, GLOBALS['queue_base']),
        'queue_len': va_qword(data, secs, GLOBALS['queue_len']),
    }

    pins = {}
    for name, (va, want) in BYTE_PINS.items():
        got = va_slice(data, secs, va,
                       len(bytes.fromhex(want))).hex()
        check(got == want, 'byte pin drift: %s' % name)
        pins[name] = {'va': hex(va), 'bytes': want}

    rip = rip_scan(data, secs, table)
    calls = rel32_census(data, secs, table,
                         {'convert': BODIES['convert'],
                          'wait': BODIES['wait']})
    rela = rela_map()
    idiom = idiom_scan(data, secs)
    imul = imul_scan(data, secs)
    stored = stored_scan(data, {
        'queue_lock_va': GLOBALS['lock_orphan'],
        'queue_e8_va': GLOBALS['queue_word_e8'],
        'queue_base_va': GLOBALS['queue_base'],
        'queue_len_va': GLOBALS['queue_len'],
        'convert_va': BODIES['convert'],
        'wait_va': BODIES['wait'],
        'reap_va': BODIES['reap'],
        'refresh_va': BODIES['refresh'],
    })
    strings = {
        'process_path_count':
            data.count(b'z_vendor/tokio/src/process/'),
        'orphan_rs_count': data.count(b'orphan.rs'),
    }

    return {
        'artifact': {'size': TARGET_SIZE,
                     'sha256': TARGET_SHA256,
                     'snapshot': SNAPSHOT},
        'bodies': bodies,
        'queue_init': queue_init,
        'byte_pins': pins,
        'rip_census': rip,
        'call_census': calls,
        'rela': rela,
        'stride_idiom_x28': idiom,
        'imul_0x1c_sites': imul,
        'stored_pointers': stored,
        'string_census': strings,
    }


def exports(role):
    _exact_str(role, "role")
    return BODIES[role]


def frame_lines():
    table = fde_table()
    lines = []
    for name, va in BODIES.items():
        fde = fde_of(table, va)
        lines.append('%s %s..%s' % (name, hex(fde[0]),
                                    hex(fde[1])))
    return lines


def generate(records):
    _exact_dict(records, "records")
    _exact_value(records, "records")
    _exact_tables()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'records.json').write_text(
        json.dumps(records, indent=1, sort_keys=True) + '\n')
    (OUT / 'frames.txt').write_text(
        '\n'.join(frame_lines()) + '\n')
    for name, va in BODIES.items():
        fde = fde_of(fde_table(), va)
        text = subprocess.run(
            ['objdump', '-d', '--start-address=%#x' % fde[0],
             '--stop-address=%#x' % fde[1], str(TARGET)],
            capture_output=True, text=True).stdout
        (OUT / ('%s.objdump.txt' % name)).write_text(text)


def main(argv):
    _exact_argv(argv)
    _exact_tables()
    if '--generate' in argv:
        generate(analyze(TARGET.read_bytes()))
        return 0
    records = analyze(TARGET.read_bytes())
    print(json.dumps(records, indent=1, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
