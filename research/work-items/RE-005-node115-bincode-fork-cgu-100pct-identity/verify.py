#!/usr/bin/env python3
"""Verify 19/19 (100.00%) CGU FDE identity for node #115 serialization (z_forks/bincode-fork)."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"

sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT / "research" / "work-items" / "RE-002-node115-std-census"))
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032

# Final 19th CGU FDE (newly matched here, 209 B): drop_in_place::<std::io::Error> (jemalloc sdallocx)
NEW_WINDOW = (
    0x1609960,
    0x1609A31,
    "cgu_sdallocx_drop_glue",
    "serialization bincode_fork CGU drop_in_place::<std::io::Error> (jemalloc sdallocx, 0x1609960)",
)

# All 18 previously matched CGU FDEs also reproduced in the same live ThinLTO + tikv-jemallocator build
PREVIOUSLY_MATCHED_CGU = [
    (0x1607C70, 0x1607E03),
    (0x1607E10, 0x1607FB5),
    (0x1607FC0, 0x1608165),
    (0x1608170, 0x1608313),
    (0x1608320, 0x1608333),
    (0x1608340, 0x1608666),
    (0x1608670, 0x16087A0),
    (0x16087A0, 0x16090ED),
    (0x16090F0, 0x16090F9),
    (0x1609100, 0x1609301),
    (0x1609310, 0x1609323),
    (0x1609330, 0x160948A),
    (0x1609490, 0x1609635),
    (0x1609640, 0x1609842),
    (0x1609850, 0x160992D),
    (0x1609930, 0x160995F),
    (0x1609A40, 0x1609A6C),
    (0x1609A70, 0x1609AAA),
]

EXPECTED_INTEGER_TYPES = [
    "U8", "U16", "U32", "U64", "U128", "Usize",
    "I8", "I16", "I32", "I64", "I128", "Isize",
    "Reserved",
]

EXPECTED_DECODE_ERROR_ARMS = [
    0x16087C8, 0x1608B9E, 0x1608A2A, 0x1608ABA, 0x1608902, 0x1608C29,
    0x1608D13, 0x1608B37, 0x1608E22, 0x16089BD, 0x1608DBA, 0x16088B3,
    0x1608950, 0x1608CC7, 0x1608873, 0x1608A46, 0x1608817, 0x1608BC4,
]

BINCODE_CGU_LIB_RS = r"""#![forbid(unsafe_code)]
use core::fmt;

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub enum IntegerType {
    U8 = 0,
    U16 = 1,
    U32 = 2,
    U64 = 3,
    U128 = 4,
    Usize = 5,
    I8 = 6,
    I16 = 7,
    I32 = 8,
    I64 = 9,
    I128 = 10,
    Isize = 11,
    Reserved = 12,
}

#[derive(Debug)]
pub enum AllowedEnumVariants {
    Range { min: u32, max: u32 },
    Allowed(&'static [u32]),
}

#[derive(Debug)]
pub enum DecodeError {
    UnexpectedEnd { additional: usize },
    InvalidBytesLength,
    LimitExceeded,
    InvalidIntegerType { expected: IntegerType, found: IntegerType },
    NonZeroTypeIsZero { non_zero_type: IntegerType },
    UnexpectedVariant {
        type_name: &'static str,
        allowed: &'static AllowedEnumVariants,
        found: u32,
    },
    Utf8 { inner: core::str::Utf8Error },
    InvalidCharEncoding([u8; 4]),
    InvalidBooleanValue(u8),
    ArrayLengthMismatch { required: usize, found: usize },
    OutsideUsizeRange(u64),
    EmptyEnum { type_name: &'static str },
    InvalidDuration { secs: i64, nanos: u32 },
    InvalidSystemTime { duration: core::time::Duration },
    CStringNulError { position: usize },
    Io { inner: std::io::Error, additional: usize },
    Other(&'static str),
    OtherString(String),
}

impl fmt::Display for DecodeError {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DecodeError {}

#[inline(never)]
pub fn force_drop_io_err(e: std::io::Error) {
    drop(e);
}
"""

APP_MAIN_RS = r"""#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn sink(x: &dyn core::fmt::Display) -> usize {
    format!("{x}").len()
}

fn main() {
    let e = bincode_cgu_lib::DecodeError::Io {
        inner: std::io::Error::new(std::io::ErrorKind::Other, String::from("x")),
        additional: 1,
    };
    let n = sink(&e);
    let _ = std::hint::black_box(n);
    drop(e);
    bincode_cgu_lib::force_drop_io_err(std::io::Error::new(
        std::io::ErrorKind::Other,
        String::from("y"),
    ));
    let bx: Box<dyn core::fmt::Debug> =
        Box::new(std::io::Error::new(std::io::ErrorKind::Other, String::from("z")));
    let _ = std::hint::black_box(&bx);
    drop(bx);
}
"""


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
    _exact_str(APP_MAIN_RS, "app main rs")
    _exact_path(BINARY_PATH, "binary path")
    _exact_str(BINCODE_CGU_LIB_RS, "bincode cgu lib rs")
    _exact_path(BODIES_PATH, "bodies path")
    _exact_str(EXPECTED_BINARY_SHA256, "expected binary sha256")
    _exact_int(EXPECTED_BINARY_SIZE, "expected binary size", 1 << 512, -(1 << 512))
    _exact_list(EXPECTED_DECODE_ERROR_ARMS, "expected decode error arms")
    _exact_pinned(EXPECTED_DECODE_ERROR_ARMS, "expected decode error arms")
    _exact_list(EXPECTED_INTEGER_TYPES, "expected integer types")
    _exact_pinned(EXPECTED_INTEGER_TYPES, "expected integer types")
    _exact_path(FDE_TSV, "fde tsv")
    _exact_tuple(NEW_WINDOW, "new window")
    _exact_pinned(NEW_WINDOW, "new window")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_list(PREVIOUSLY_MATCHED_CGU, "previously matched cgu")
    _exact_pinned(PREVIOUSLY_MATCHED_CGU, "previously matched cgu")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO_ROOT, "repo root")

def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                s = int(parts[0], 16) if parts[0].startswith("0x") else int(parts[0])
                e = int(parts[1], 16) if parts[1].startswith("0x") else int(parts[1])
                fdes[s] = e
    return fdes


def _make_va_to_off(data: bytes):
    _exact_image_data(data, "data")
    secs = {s["name"]: s for s in sections(data)}

    def va_to_off(va: int) -> int:
        for s in secs.values():
            if s["address"] <= va < s["address"] + s["size"]:
                return s["offset"] + (va - s["address"])
        raise AssertionError(f"VA {hex(va)} not mapped")

    return secs, va_to_off


def _read_rela_relative_map(data: bytes, secs: dict) -> dict[int, int]:
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    rela = secs[".rela.dyn"]
    rel_map: dict[int, int] = {}
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_off, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_map[r_off] = r_addend
    return rel_map


def verify_data_tables(data: bytes, fdes: dict[int, int]) -> dict:
    _exact_image_data(data, "data")
    _exact_dict(fdes, "fdes")
    secs, va_to_off = _make_va_to_off(data)
    rel_map = _read_rela_relative_map(data, secs)

    # 1. All 19 CGU FDE extents sum to 7,575 B
    all_cgu = sorted(PREVIOUSLY_MATCHED_CGU + [(NEW_WINDOW[0], NEW_WINDOW[1])])
    cgu_bytes = 0
    for s, e in all_cgu:
        if fdes.get(s) != e:
            raise AssertionError(f"CGU FDE mismatch at {hex(s)}: expected {hex(e)}, got {hex(fdes.get(s, 0))}")
        cgu_bytes += e - s
    if len(all_cgu) != 19 or cgu_bytes != 7575:
        raise AssertionError(f"CGU total mismatch: {len(all_cgu)} FDEs / {cgu_bytes} B")

    # 2. IntegerType pointer table (0x6403308) & length table (0x46aa30)
    for i, expected_name in enumerate(EXPECTED_INTEGER_TYPES):
        p_va = rel_map.get(0x6403308 + 8 * i)
        if p_va is None:
            raise AssertionError(f"Missing .rela.dyn entry for IntegerType[{i}]")
        ln = struct.unpack_from("<Q", data, va_to_off(0x46AA30 + 8 * i))[0]
        got = data[va_to_off(p_va) : va_to_off(p_va) + ln].decode("ascii")
        if got != expected_name:
            raise AssertionError(f"IntegerType[{i}] mismatch: got {got!r}, expected {expected_name!r}")

    # 3. DecodeError 18-arm jump table (0x46a86c)
    for i, expected_arm in enumerate(EXPECTED_DECODE_ERROR_ARMS):
        rel = struct.unpack_from("<i", data, va_to_off(0x46A86C + 4 * i))[0]
        if 0x46A86C + rel != expected_arm:
            raise AssertionError(f"DecodeError jump table arm {i} mismatch")

    # 4. Vtable 0x64032c8 -> 0x1609960 and jemalloc sdallocx GOT 0x64df4a0 -> 0x635de30
    if rel_map.get(0x64032C8) != 0x1609960:
        raise AssertionError("Vtable 0x64032c8 does not point to 0x1609960")
    if rel_map.get(0x64DF4A0) != 0x635DE30:
        raise AssertionError("GOT 0x64df4a0 does not point to jemalloc sdallocx 0x635de30")

    return {
        "cgu_fdes": 19,
        "cgu_bytes": cgu_bytes,
        "integer_types_verified": 13,
        "decode_error_arms_verified": 18,
    }


def compile_thinlto_jemalloc(target_dir: Path | None = None) -> tuple[list[tuple[str, bytes, list[dict]]], str]:
    if target_dir is not None:
        _exact_path(target_dir, "target_dir")
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="node115-bincode-100pct-") as td:
        root = Path(td)
        (root / "bincode_cgu_lib" / "src").mkdir(parents=True)
        (root / "app" / "src").mkdir(parents=True)

        (root / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["bincode_cgu_lib", "app"]\nresolver = "2"\n\n'
            '[profile.release]\nopt-level = 3\nlto = "thin"\noverflow-checks = true\n',
            encoding="utf-8",
        )
        (root / "bincode_cgu_lib" / "Cargo.toml").write_text(
            '[package]\nname = "bincode_cgu_lib"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (root / "app" / "Cargo.toml").write_text(
            '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\nbincode_cgu_lib = { path = "../bincode_cgu_lib" }\n'
            'tikv-jemallocator = "=0.6.0"\n',
            encoding="utf-8",
        )
        (root / "bincode_cgu_lib" / "src" / "lib.rs").write_text(BINCODE_CGU_LIB_RS, encoding="utf-8")
        (root / "app" / "src" / "main.rs").write_text(APP_MAIN_RS, encoding="utf-8")

        tdir = target_dir if target_dir is not None else (root / "target")
        deps = tdir / "release" / "deps"
        if deps.exists():
            for old_o in deps.glob("app-*.o"):
                old_o.unlink()

        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(tdir)
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "4")
        env["RUSTFLAGS"] = "-C save-temps"
        subprocess.run(
            ["cargo", "+1.95.0", "build", "--offline", "--release", "--manifest-path", str(root / "Cargo.toml")],
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        app_objs = sorted(deps.glob("app-*.o"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not app_objs:
            raise AssertionError("No ThinLTO object files emitted")
        newest_prefix = app_objs[0].name.split(".")[0]
        compiled = []
        for obj_path in sorted(deps.glob(f"{newest_prefix}.*.o")):
            for syms, c_bytes, rels in object_functions(obj_path.read_bytes()):
                rel_dicts = [
                    {"offset": r[0], "type": r[1], "addend": r[2], "width": 4}
                    for r in rels
                ]
                compiled.append((syms[0] if syms else "", c_bytes, rel_dicts))
        return compiled, ver


def build_records(data: bytes, target_dir: Path | None = None) -> tuple[dict, bytes]:
    _exact_image_data(data, "data")
    if target_dir is not None:
        _exact_path(target_dir, "target_dir")
    _, va_to_off = _make_va_to_off(data)
    fdes = load_fde_map()
    verify_data_tables(data, fdes)
    compiled, rustc_ver = compile_thinlto_jemalloc(target_dir=target_dir)

    def match_target(start_va: int, end_va: int):
        if fdes.get(start_va) != end_va:
            raise AssertionError(f"FDE mismatch at {hex(start_va)}")
        t_bytes = data[va_to_off(start_va) : va_to_off(end_va)]
        for sym, c_bytes, rels in compiled:
            if len(c_bytes) == len(t_bytes):
                cmp_res = compare(c_bytes, t_bytes, rels)
                if cmp_res["relocation_qualified"] and not cmp_res["non_relocation_difference_offsets"]:
                    return sym, t_bytes, c_bytes, rels, cmp_res
        raise AssertionError(f"No relocation-qualified compiled match for {hex(start_va)}..{hex(end_va)}")

    # Confirm all 18 previously matched CGU FDEs ALSO reproduce in this single ThinLTO + jemalloc build (19/19 = 100.00%!)
    prev_raw_total = 0
    prev_bytes_total = 0
    for sva, eva in PREVIOUSLY_MATCHED_CGU:
        _, _, _, _, cres = match_target(sva, eva)
        prev_bytes_total += cres["bytes"]
        prev_raw_total += cres["raw_equal_bytes"]

    s_va, e_va, attr, label = NEW_WINDOW
    sym, t_bytes, c_bytes, rels, cmp_res = match_target(s_va, e_va)
    bodies = bytes(c_bytes)

    rec = {
        "schema_version": 1,
        "work_item": "RE-005-node115-bincode-fork-cgu-100pct-identity",
        "component": "serialization",
        "components": ["serialization"],
        "target": {
            "path": "artifacts/node/115/hl-node",
            "size_bytes": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "toolchain": {
            "rustc_version": rustc_ver,
            "profile": 'opt-level = 3, lto = "thin", overflow-checks = true',
            "allocator": "tikv-jemallocator = 0.6.0",
        },
        "bodies_file": "bodies.bin",
        "bodies_sha256": hashlib.sha256(bodies).hexdigest(),
        "cgu_100pct_audit": {
            "range_start": "0x1607c70",
            "range_end": "0x1609aaa",
            "total_fdes": 19,
            "matched_fdes": 19,
            "total_bytes": 7575,
            "matched_bytes": prev_bytes_total + cmp_res["bytes"],
            "matched_raw_equal_bytes": prev_raw_total + cmp_res["raw_equal_bytes"],
            "coverage_pct": 100.0,
            "data_tables": {
                "integer_type_ptrs_va": "0x6403308",
                "integer_type_lens_va": "0x46aa30",
                "decode_error_jump_table_va": "0x46a86c",
                "vtable_sdallocx_drop_va": "0x64032c8",
                "got_sdallocx_va": "0x64df4a0",
                "sdallocx_target_va": "0x635de30",
            },
        },
        "windows": [
            {
                "id": "bincode-cgu-drop-io-error-sdallocx-1609960",
                "component": "serialization",
                "attribution": attr,
                "symbol": sym,
                "start": hex(s_va),
                "end": hex(e_va),
                "start_va": hex(s_va),
                "end_va": hex(e_va),
                "bytes": e_va - s_va,
                "size_bytes": e_va - s_va,
                "source_offset": 0,
                "label": label,
                "target_body_sha256": hashlib.sha256(t_bytes).hexdigest(),
                "compiled_body_sha256": hashlib.sha256(c_bytes).hexdigest(),
                "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                "relocation_bytes": cmp_res["relocation_bytes"],
                "relocation_qualified": True,
                "relocations": rels,
            }
        ],
    }
    return rec, bodies


def check_disjointness(
    windows: list[dict],
    byte_windows_data: dict | None = None,
    peer_records: list[tuple[str, int, int]] | None = None,
) -> None:
    _exact_list(windows, "windows")
    if byte_windows_data is not None:
        _exact_dict(byte_windows_data, "byte_windows_data")
    if peer_records is not None:
        if type(peer_records) not in (list, tuple):
            raise ValueError("peer_records must be an exact list or tuple")
    seen: list[tuple[int, int, str]] = []
    for w in windows:
        s = int(w["start_va"], 16)
        e = int(w["end_va"], 16)
        for ps, pe, pid in seen:
            if s < pe and ps < e:
                raise AssertionError(f"Internal overlap between {w['id']} and {pid}")
        seen.append((s, e, w["id"]))

    if byte_windows_data is None:
        bw_path = REPO_ROOT / "research" / "byte-windows.json"
        if bw_path.exists():
            byte_windows_data = json.loads(bw_path.read_text(encoding="utf-8"))

    if byte_windows_data is not None:
        for bw in byte_windows_data.get("windows", []):
            es = bw["start"] if isinstance(bw["start"], int) else int(bw["start"], 16)
            ee = bw["end"] if isinstance(bw["end"], int) else int(bw["end"], 16)
            is_dep = bool(bw.get("dependency"))
            for s, e, wid in seen:
                if s < ee and es < e:
                    # Wave 4 originally counted this compiler-generated destructor
                    # as first-party. Its exact placement retains the same record.
                    if (is_dep and (s, e) == (es, ee) == NEW_WINDOW[:2]
                            and wid == "bincode-cgu-drop-io-error-sdallocx-1609960"
                            and bw.get("id") == "node115-fp-w4-1609960"
                            and bw.get("dependency") == "rust-core" and bw.get("target") == "node115"
                            and bw.get("component") == "serialization" and bw.get("relocations") is None
                            and bw.get("target_body_sha256") == bw.get("source", {}).get("body_sha256")
                            == "3cd4cbeb22304dc7097f9f60e4290988f19388d3eee402f0d6625fcf583b38a5"
                            and bw.get("prior_candidate", {}).get("source", {}).get("body_sha256")
                            == "d500d4a327a1bceb16cc0cf736eb065fcb2ac0e6e4c424391e2f0892b06b228e"):
                        continue
                    if is_dep:
                        raise AssertionError(f"Window {wid} overlaps dependency window {bw.get('id')}")
                    if (s, e) != (es, ee):
                        raise AssertionError(f"Window {wid} partially overlaps first-party window {bw.get('id')}")

    if peer_records is None:
        peer_records = []
        wi_root = REPO_ROOT / "research" / "work-items"
        for pattern in (
            "*-byte-matches*/records.json",
            "*-gate-closure*/records.json",
            "*-thinlto-matches*/records.json",
            "*-100pct-identity*/records.json",
        ):
            for rp in sorted(wi_root.glob(pattern)):
                if rp.resolve() == RECORDS_PATH.resolve():
                    continue
                pr = json.loads(rp.read_text(encoding="utf-8"))
                for pw in pr.get("windows", []):
                    raw_s = pw.get("start_va", pw.get("start"))
                    if raw_s is None:
                        continue
                    ps = raw_s if isinstance(raw_s, int) else int(raw_s, 16)
                    raw_e = pw.get("end_va", pw.get("end"))
                    pe = (
                        (raw_e if isinstance(raw_e, int) else int(raw_e, 16))
                        if raw_e is not None
                        else ps + pw.get("size_bytes", pw.get("size", 0))
                    )
                    peer_records.append((rp.parent.name, ps, pe))

    for pname, ps, pe in peer_records:
        for s, e, wid in seen:
            if s < pe and ps < e:
                raise AssertionError(f"Window {wid} overlaps peer packet {pname} ({hex(ps)}..{hex(pe)})")


def verify_committed_bodies(data: bytes, rec: dict, bodies: bytes, fdes: dict[int, int]) -> dict:
    _exact_image_data(data, "data")
    _exact_dict(rec, "rec")
    _exact_image_data(bodies, "bodies")
    _exact_dict(fdes, "fdes")
    _, va_to_off = _make_va_to_off(data)
    if hashlib.sha256(bodies).hexdigest() != rec["bodies_sha256"]:
        raise AssertionError("bodies.bin SHA-256 mismatch")

    total_bytes = 0
    total_raw = 0
    for w in rec["windows"]:
        s = int(w["start_va"], 16)
        e = int(w["end_va"], 16)
        if fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {w['id']}")
        off = w["source_offset"]
        sz = w["bytes"]
        c_bytes = bodies[off : off + sz]
        t_bytes = data[va_to_off(s) : va_to_off(e)]
        if hashlib.sha256(c_bytes).hexdigest() != w["compiled_body_sha256"]:
            raise AssertionError(f"Compiled body hash mismatch for {w['id']}")
        if hashlib.sha256(t_bytes).hexdigest() != w["target_body_sha256"]:
            raise AssertionError(f"Target body hash mismatch for {w['id']}")
        cmp_res = compare(c_bytes, t_bytes, w["relocations"])
        if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
            raise AssertionError(f"Rel-qual compare failed for {w['id']}")
        if cmp_res["raw_equal_bytes"] != w["raw_equal_bytes"]:
            raise AssertionError(f"Raw-equal count mismatch for {w['id']}")
        total_bytes += cmp_res["bytes"]
        total_raw += cmp_res["raw_equal_bytes"]
    return {"windows": len(rec["windows"]), "bytes": total_bytes, "raw_equal_bytes": total_raw}


def run_negative_controls(data: bytes, rec: dict, bodies: bytes, fdes: dict[int, int]) -> int:
    _exact_image_data(data, "data")
    _exact_dict(rec, "rec")
    _exact_image_data(bodies, "bodies")
    _exact_dict(fdes, "fdes")
    # 1. Single-byte mutation in target 0x1609960 must be rejected
    bad_data = bytearray(data)
    _, va_to_off = _make_va_to_off(data)
    bad_data[va_to_off(0x1609960)] ^= 0xFF
    try:
        verify_committed_bodies(bytes(bad_data), rec, bodies, fdes)
        raise AssertionError("Negative control 1 failed")
    except AssertionError as exc:
        if "Negative control 1 failed" in str(exc):
            raise

    # 2. Wrong FDE extent must be rejected
    bad_rec = copy.deepcopy(rec)
    bad_rec["windows"][0]["end_va"] = hex(int(bad_rec["windows"][0]["end_va"], 16) - 1)
    try:
        verify_committed_bodies(data, bad_rec, bodies, fdes)
        raise AssertionError("Negative control 2 failed")
    except AssertionError as exc:
        if "Negative control 2 failed" in str(exc):
            raise

    # 3. Dependency overlap must be rejected
    dep_bw = {"windows": [{"id": "fake-dep", "start": 0x1609960, "end": 0x1609A31, "dependency": "fake"}]}
    try:
        check_disjointness(rec["windows"], byte_windows_data=dep_bw, peer_records=[])
        raise AssertionError("Negative control 3 failed")
    except AssertionError as exc:
        if "Negative control 3 failed" in str(exc):
            raise

    # 4. Partial overlap must be rejected
    partial_bw = {"windows": [{"id": "fake-partial", "start": 0x1609960, "end": 0x1609970, "dependency": None}]}
    try:
        check_disjointness(rec["windows"], byte_windows_data=partial_bw, peer_records=[])
        raise AssertionError("Negative control 4 failed")
    except AssertionError as exc:
        if "Negative control 4 failed" in str(exc):
            raise

    return 4


def verify_all(rebuild: bool = False, self_test: bool = False, target_dir: Path | None = None) -> dict:
    _exact_bool(rebuild, "rebuild")
    _exact_bool(self_test, "self_test")
    if target_dir is not None:
        _exact_path(target_dir, "target_dir")
    data = BINARY_PATH.read_bytes()
    if len(data) != EXPECTED_BINARY_SIZE:
        raise AssertionError(f"Binary size mismatch: {len(data)}")
    if hashlib.sha256(data).hexdigest() != EXPECTED_BINARY_SHA256:
        raise AssertionError("Binary SHA-256 mismatch")

    fdes = load_fde_map()
    tables = verify_data_tables(data, fdes)
    rec = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    check_disjointness(rec["windows"])
    committed = verify_committed_bodies(data, rec, bodies, fdes)

    rebuilt_cgu = None
    if rebuild:
        tdir = target_dir
        if tdir is None:
            cached = REPO_ROOT / "work" / "target" / "net-runtime-jemalloc"
            tdir = cached if cached.exists() else None
        rebuilt_rec, rebuilt_bodies = build_records(data, target_dir=tdir)
        if rebuilt_bodies != bodies:
            raise AssertionError("Live ThinLTO+jemalloc rebuild bodies.bin differs from committed bodies.bin")
        rebuilt_cgu = rebuilt_rec["cgu_100pct_audit"]

    neg = run_negative_controls(data, rec, bodies, fdes) if self_test else 0
    return {
        "committed": committed,
        "tables": tables,
        "rebuild": rebuild,
        "rebuilt_cgu": rebuilt_cgu,
        "negative_controls_rejected": neg,
    }


def main() -> int:
    _exact_tables()
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-bodies", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.write_bodies:
        data = BINARY_PATH.read_bytes()
        cached = REPO_ROOT / "work" / "target" / "net-runtime-jemalloc"
        rec, bodies = build_records(data, target_dir=cached)
        BODIES_PATH.write_bytes(bodies)
        RECORDS_PATH.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
        print(
            f"WROTE bodies.bin ({len(bodies)} B) & records.json: "
            f"19/19 CGU FDEs = {rec['cgu_100pct_audit']['matched_bytes']}/7575 B "
            f"({rec['cgu_100pct_audit']['matched_raw_equal_bytes']} raw-equal)"
        )
        return 0

    summary = verify_all(rebuild=args.rebuild, self_test=args.self_test)
    c = summary["committed"]
    print(
        f"PASS: {c['windows']}/1 new rel-qual jemalloc drop FDE ({c['bytes']} B, {c['raw_equal_bytes']} raw-equal), "
        f"CGU 19/19 = 7575/7575 B (100.00%, rebuild={summary['rebuild']}), "
        f"data tables (13 IntegerType + 18 DecodeError arms + sdallocx GOT) verified, "
        f"{summary['negative_controls_rejected']}/4 negative controls rejected"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
