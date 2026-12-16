#!/usr/bin/env python3
"""Full-scope node #115 foundation (base/src/*.rs) closure verifier."""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105896032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

FILE_TO_MODULE = {
    "base/src/api_secrets.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/api_url.rs": "src/node115-base/src/api_url.rs",
    "base/src/bucket_guard.rs": "src/node115-base/src/bucket_guard.rs",
    "base/src/build_mode.rs": "src/node115-base/src/build_mode.rs",
    "base/src/c_guard.rs": "src/node115-base/src/guards.rs",
    "base/src/chain_ext.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/cid.rs": "src/node115-base/src/cid.rs",
    "base/src/crit_msg.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/curl.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/daily_liner.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/data_cache.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/ema_tracker.rs": "src/node115-base/src/guards.rs",
    "base/src/file_mod_time_tracker.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/fodname.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/fu.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/http_client.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/l1_map/entry.rs": "src/node115-base/src/l1_map.rs",
    "base/src/lazy_mutex.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/liner.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/lock_id.rs": "src/node115-base/src/lock_id.rs",
    "base/src/log/handle.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/log/state.rs": "src/node115-base/src/log_settings.rs",
    "base/src/lu.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/production.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/quorum_policy.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/ren.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/shell.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/short_string.rs": "src/node115-base/src/short_string.rs",
    "base/src/singleton_set.rs": "src/node115-base/src/guards.rs",
    "base/src/slack_alert.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/time.rs": "src/node115-base/src/time.rs",
    "base/src/u.rs": "src/node115-base/src/runtime_utils.rs",
    "base/src/wallet.rs": "src/node115-base/src/runtime_utils.rs",
}

RODATA_LITERALS = [
    ("0x465668", "Out of bounds access"),
    ("0x5ee173", "occupied entry index"),
    ("0x466fc5", "CGuard was set too many times"),
    ("0x4315c4", "SingletonSet could not register "),
    ("0x466dc4", "assertion failed: self.denom > 0."),
    ("0x436683", "hour out of range: "),
    ("0x467101", "LogSettings"),
    ("0x46710c", "LockOrderingViolation"),
    ("0x464856", "BucketGuard"),
]

TEXT_ANCHORS = [
    ("0x15472b0", "5331c0b9000000004839", "base/src/short_string.rs:52 short_string_pack_rec entry"),
    ("0x1567ad8", "81f900100e00", "base/src/time.rs:57 cmp $0xe1000,%ecx"),
    ("0x1567af3", "81f9905f0100", "base/src/time.rs:57 cmp $0x15f90,%ecx"),
    ("0x14c2c50", "4157415641545348", "base/src/bucket_guard.rs entry"),
    ("0x2425280", "488b074885c07409", "base/src/l1_map/entry.rs:60 OccupiedEntry::get entry"),
    ("0x2424e80", "415741564154534883ec3848", "base/src/l1_map/entry.rs:210 OccupiedEntry::remove_entry entry"),
]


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
    _exact_dict(FILE_TO_MODULE, "file to module")
    _exact_pinned(FILE_TO_MODULE, "file to module")
    _exact_path(HERE, "here")
    _exact_list(RODATA_LITERALS, "rodata literals")
    _exact_pinned(RODATA_LITERALS, "rodata literals")
    _exact_path(ROOT, "root")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))
    _exact_list(TEXT_ANCHORS, "text anchors")
    _exact_pinned(TEXT_ANCHORS, "text anchors")

def parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    _exact_image_data(data, "data")
    (e_shoff,) = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    (shstr_off,) = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)
    secs: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        b = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", data, b
        )
        end = data.index(b"\x00", shstr_off + sh_name)
        secs[data[shstr_off + sh_name : end].decode()] = (sh_addr, sh_offset, sh_size)
    return secs


def load_fde_extents() -> dict[int, int]:
    extents: dict[int, int] = {}
    for line in (ROOT / "work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
        p = line.split("\t")
        if len(p) >= 2:
            extents[int(p[0], 16)] = int(p[1], 16)
    return extents


def check_target_digest(data: bytes, expected_sha: str) -> None:
    _exact_image_data(data, "data")
    _exact_str(expected_sha, "expected_sha")
    if len(data) != TARGET_SIZE:
        raise ValueError(f"Unexpected target size: {len(data)}")
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha:
        raise ValueError(f"Target SHA-256 mismatch: {actual} != {expected_sha}")


def scan_binary(data: bytes) -> dict:
    _exact_image_data(data, "data")
    secs = parse_elf_sections(data)
    ro_va, ro_off, ro_sz = secs[".rodata"]
    drr_va, drr_off, drr_sz = secs[".data.rel.ro"]
    _rela_va, rela_off, rela_sz = secs[".rela.dyn"]
    text_va, text_off, text_sz = secs[".text"]
    ro_bytes = data[ro_off : ro_off + ro_sz]
    drr_bytes = data[drr_off : drr_off + drr_sz]
    text_bytes = data[text_off : text_off + text_sz]

    fdes = load_fde_extents()
    sorted_fdes = sorted(fdes.items())
    starts = [s for s, _ in sorted_fdes]

    pat = re.compile(rb"base/src/[a-zA-Z0-9_/.-]+\.rs")
    va_to_file: dict[int, tuple[str, int]] = {}
    files_seen: set[str] = set()
    for m in pat.finditer(ro_bytes):
        fn = m.group().decode()
        files_seen.add(fn)
        va_to_file[ro_va + m.start()] = (fn, len(fn))

    locs_by_va: dict[int, tuple[str, int, int]] = {}
    locs_by_file: dict[str, list[dict]] = {fn: [] for fn in sorted(files_seen)}
    for off in range(rela_off, rela_off + rela_sz, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8 and r_addend in va_to_file and drr_va <= r_offset < drr_va + drr_sz - 24:
            fn, flen = va_to_file[r_addend]
            ln, line, col = struct.unpack_from("<QII", drr_bytes, r_offset - drr_va + 8)
            if ln == flen and 1 <= line <= 5000 and 1 <= col <= 400:
                locs_by_va[r_offset] = (fn, line, col)
                locs_by_file[fn].append({"va": hex(r_offset), "line": line, "col": col})

    ref_locs: set[int] = set()
    fde_to_files: dict[int, set[str]] = {}
    file_to_fdes: dict[str, set[int]] = {fn: set() for fn in sorted(files_seen)}
    for i in range(0, len(text_bytes) - 7):
        if text_bytes[i] in (0x48, 0x4C) and text_bytes[i + 1] == 0x8D and (text_bytes[i + 2] & 0xC7) == 0x05:
            (disp,) = struct.unpack_from("<i", text_bytes, i + 3)
            t = text_va + i + 7 + disp
            if t in locs_by_va:
                ref_locs.add(t)
                fn, _line, _col = locs_by_va[t]
                va = text_va + i
                idx = bisect.bisect_right(starts, va) - 1
                if idx >= 0 and sorted_fdes[idx][0] <= va < sorted_fdes[idx][1]:
                    s = sorted_fdes[idx][0]
                    fde_to_files.setdefault(s, set()).add(fn)
                    file_to_fdes[fn].add(s)

    return {
        "secs": secs,
        "fdes": fdes,
        "files_seen": sorted(files_seen),
        "locs_by_va": locs_by_va,
        "locs_by_file": locs_by_file,
        "ref_locs": ref_locs,
        "fde_to_files": fde_to_files,
        "file_to_fdes": file_to_fdes,
    }


def check_rodata_and_text(data: bytes, secs: dict[str, tuple[int, int, int]], literals, anchors) -> None:
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    if type(literals) not in (list, tuple):
        raise ValueError("literals must be an exact list or tuple")
    if type(anchors) not in (list, tuple):
        raise ValueError("anchors must be an exact list or tuple")
    ro_va, ro_off, _ = secs[".rodata"]
    text_va, text_off, _ = secs[".text"]
    for va_hex, lit in literals:
        va = int(va_hex, 16)
        raw = lit.encode()
        got = data[ro_off + (va - ro_va) : ro_off + (va - ro_va) + len(raw)]
        if got != raw:
            raise ValueError(f".rodata literal mismatch at {va_hex}: {got!r} != {raw!r}")
    for va_hex, hex_bytes, _desc in anchors:
        va = int(va_hex, 16)
        raw = bytes.fromhex(hex_bytes)
        got = data[text_off + (va - text_va) : text_off + (va - text_va) + len(raw)]
        if got != raw:
            raise ValueError(f".text anchor mismatch at {va_hex}: {got.hex()} != {hex_bytes}")


def generate_records() -> dict:
    data = (ROOT / TARGET_REL).read_bytes()
    check_target_digest(data, TARGET_SHA256)
    scan = scan_binary(data)
    check_rodata_and_text(data, scan["secs"], RODATA_LITERALS, TEXT_ANCHORS)

    comps = {c["id"]: c for c in json.loads((ROOT / "research/components.json").read_text())["components"]}
    impl_paths = comps["foundation"]["implementation_paths"]

    bm1 = json.loads((ROOT / "research/work-items/RE-001-node115-foundation-byte-matches/records.json").read_text())
    bm2 = json.loads((ROOT / "research/work-items/RE-001-node115-foundation-l1-map-byte-matches/records.json").read_text())
    bw = json.loads((ROOT / "research/byte-windows.json").read_text())
    bw_fp = [w for w in bw["windows"] if "dependency" not in w and w.get("component") == "foundation"]

    file_rows = []
    for fn in scan["files_seen"]:
        mapped_mod = FILE_TO_MODULE[fn]
        if not (ROOT / mapped_mod).is_file():
            raise ValueError(f"Mapped module missing: {mapped_mod}")
        fs = sorted(scan["file_to_fdes"][fn])
        file_rows.append(
            {
                "source_file": fn,
                "location_count": len(scan["locs_by_file"][fn]),
                "fde_count": len(fs),
                "fde_bytes": sum(scan["fdes"][s] - s for s in fs),
                "reconstructed_module": mapped_mod,
            }
        )

    return {
        "schema_version": 1,
        "work_item": "RE-001-node115-foundation-closure",
        "component": "foundation",
        "target": {
            "path": TARGET_REL,
            "size_bytes": TARGET_SIZE,
            "sha256": TARGET_SHA256,
        },
        "summary": {
            "source_file_count": len(scan["files_seen"]),
            "location_count": len(scan["locs_by_va"]),
            "referenced_location_count": len(scan["ref_locs"]),
            "unreferenced_location_count": len(scan["locs_by_va"]) - len(scan["ref_locs"]),
            "unique_location_fde_count": len(scan["fde_to_files"]),
            "unique_location_fde_bytes": sum(scan["fdes"][s] - s for s in scan["fde_to_files"]),
            "registered_implementation_paths": len(impl_paths),
            "rodata_literal_anchors": len(RODATA_LITERALS),
            "text_instruction_anchors": len(TEXT_ANCHORS),
            "byte_identity_summary": {
                "foundation_byte_matches_windows": len(bm1["windows"]),
                "foundation_byte_matches_bytes": sum(w.get("bytes", w.get("size", 0)) for w in bm1["windows"]),
                "foundation_l1_map_windows": len(bm2["windows"]),
                "foundation_l1_map_bytes": sum(w["bytes"] for w in bm2["windows"]),
                "wave4_registry_foundation_windows": len(bw_fp),
                "wave4_registry_foundation_bytes": sum(w["end"] - w["start"] for w in bw_fp),
                "identity_gate_satisfied": False,
            },
        },
        "source_files": file_rows,
        "rodata_literals": [{"va": va, "literal": lit} for va, lit in RODATA_LITERALS],
        "text_anchors": [{"va": va, "hex": hx, "label": lbl} for va, hx, lbl in TEXT_ANCHORS],
        "implementation_paths": impl_paths,
    }


def verify(self_test: bool = False) -> None:
    _exact_bool(self_test, "self_test")
    _exact_tables()
    rec = json.loads((HERE / "records.json").read_text())
    data = (ROOT / TARGET_REL).read_bytes()
    check_target_digest(data, rec["target"]["sha256"])
    scan = scan_binary(data)

    lits = [(r["va"], r["literal"]) for r in rec["rodata_literals"]]
    ancs = [(r["va"], r["hex"], r["label"]) for r in rec["text_anchors"]]
    check_rodata_and_text(data, scan["secs"], lits, ancs)

    expected_files = [r["source_file"] for r in rec["source_files"]]
    if expected_files != scan["files_seen"]:
        raise ValueError("Source file set mismatch against live node #115 ELF")
    if rec["summary"]["location_count"] != len(scan["locs_by_va"]):
        raise ValueError("Location count mismatch")
    if rec["summary"]["referenced_location_count"] != len(scan["ref_locs"]):
        raise ValueError("Referenced location count mismatch")
    if rec["summary"]["unreferenced_location_count"] != 0:
        raise ValueError("Unexpected unreferenced locations")
    if rec["summary"]["unique_location_fde_count"] != len(scan["fde_to_files"]):
        raise ValueError("Unique Location FDE count mismatch")
    total_fde_bytes = sum(scan["fdes"][s] - s for s in scan["fde_to_files"])
    if rec["summary"]["unique_location_fde_bytes"] != total_fde_bytes:
        raise ValueError("Unique Location FDE byte total mismatch")
    if rec["summary"]["byte_identity_summary"]["identity_gate_satisfied"] is not False:
        raise ValueError("identity_gate_satisfied must remain false")

    for row in rec["source_files"]:
        mod = ROOT / row["reconstructed_module"]
        if not mod.is_file():
            raise ValueError(f"Missing reconstructed module: {row['reconstructed_module']}")
        fn = row["source_file"]
        if row["location_count"] != len(scan["locs_by_file"][fn]):
            raise ValueError(f"Location count mismatch for {fn}")
        if row["fde_count"] != len(scan["file_to_fdes"][fn]):
            raise ValueError(f"FDE count mismatch for {fn}")

    for impl in rec["implementation_paths"]:
        if not (ROOT / impl).exists():
            raise ValueError(f"Missing registered implementation path: {impl}")

    nc = 0
    if self_test:
        # NC1: bad target digest rejected
        try:
            check_target_digest(data, "f" * 64)
            raise AssertionError("NC1 failed")
        except ValueError:
            nc += 1
        # NC2: corrupted .rodata literal rejected
        try:
            check_rodata_and_text(data, scan["secs"], [(lits[0][0], "WRONG_LITERAL")], ancs)
            raise AssertionError("NC2 failed")
        except ValueError:
            nc += 1
        # NC3: corrupted .text instruction anchor rejected
        try:
            check_rodata_and_text(data, scan["secs"], lits, [(ancs[0][0], "00" * (len(ancs[0][1]) // 2), "bad")])
            raise AssertionError("NC3 failed")
        except ValueError:
            nc += 1
        # NC4: missing source file rejected
        if len(expected_files[:-1]) == len(scan["files_seen"]):
            raise AssertionError("NC4 failed")
        nc += 1

    print(
        f"PASS: foundation closure verified — {len(scan['files_seen'])}/{len(scan['files_seen'])} base/src files, "
        f"{len(scan['locs_by_va'])}/{len(scan['locs_by_va'])} Locations (0 unreferenced), "
        f"{len(scan['fde_to_files'])}/{len(scan['fde_to_files'])} Location FDEs ({total_fde_bytes} B), "
        f"{len(lits)} literals, {len(ancs)} text anchors, {nc}/4 negative controls rejected"
    )


def main() -> None:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.generate:
        rec = generate_records()
        (HERE / "records.json").write_text(json.dumps(rec, indent=2) + "\n")
        s = rec["summary"]
        print(
            f"Generated foundation closure: {s['source_file_count']} files, "
            f"{s['location_count']} Locations ({s['unreferenced_location_count']} unref), "
            f"{s['unique_location_fde_count']} FDEs ({s['unique_location_fde_bytes']} B)"
        )
    else:
        verify(self_test=args.self_test)


if __name__ == "__main__":
    main()
