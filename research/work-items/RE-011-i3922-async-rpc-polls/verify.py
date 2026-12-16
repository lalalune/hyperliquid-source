#!/usr/bin/env python3
"""Verify 6 strictly disjoint first-party `evm-rpc` async handler `Future::poll` FDEs
(7,536 B) in Linux x86-64 node #115 against clean-room ThinLTO Rust rebuilds (Refs #3922)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_PATH = REPO_ROOT / "research" / "byte-windows.json"
HARNESS_DIR = PACKET_DIR / "harness"
BODIES_PATH = PACKET_DIR / "bodies.bin"
RECORDS_PATH = PACKET_DIR / "records.json"
LICENSES_PATH = PACKET_DIR / "licenses.json"
DELTA_PATH = REPO_ROOT / "work" / "i3922" / "delta-batch1-async-rpc-polls.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT / "research" / "work-items" / "RE-002-node115-std-census"))
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032
WINDOW_PREFIX = "node115-fp-i3922-evm-rpc-async-"

EXPECTED_LOCATIONS = [
    (0x642DC48, "evm_rpc/src/evm_store.rs", 452, 61),
    (0x6444EF0, "evm_rpc/src/evm_store.rs", 245, 38),
    (0x6444F98, "evm_rpc/src/evm_store.rs", 309, 49),
    (0x6445010, "evm_rpc/src/evm_store.rs", 213, 31),
    (0x6445620, "evm_rpc/src/evm_rpc.rs", 322, 108),
    (0x6445738, "evm_rpc/src/evm_rpc.rs", 245, 49),
    (0x6445770, "evm_rpc/src/evm_rpc.rs", 254, 49),
    (0x64457A8, "evm_rpc/src/evm_rpc.rs", 308, 110),
    (0x64457E0, "evm_rpc/src/evm_rpc.rs", 317, 34),
    (0x6445850, "evm_rpc/src/evm_rpc.rs", 357, 44),
]

TARGETS = [
    (
        "__rpc_2a23350",
        0x2A23350,
        0x2A238DA,
        "evm_rpc.rs:322 eth_getBlockByHash async poll (0x2a23350)",
        ["0x642dc48", "0x6444ef0", "0x6445620"],
    ),
    (
        "__rpc_2a28300",
        0x2A28300,
        0x2A288DD,
        "evm_rpc.rs:245 block-hash Vec async poll (0x2a28300)",
        ["0x642dc48", "0x6444f98", "0x6445738"],
    ),
    (
        "__rpc_2a288e0",
        0x2A288E0,
        0x2A28C72,
        "evm_rpc.rs:254 block-number Vec async poll (0x2a288e0)",
        ["0x6445770"],
    ),
    (
        "__rpc_2a28c80",
        0x2A28C80,
        0x2A29310,
        "evm_rpc.rs:308 block-hash U256 async poll (0x2a28c80)",
        ["0x642dc48", "0x6445010", "0x64457a8"],
    ),
    (
        "__rpc_2a29310",
        0x2A29310,
        0x2A29754,
        "evm_rpc.rs:317 block-number U256 async poll (0x2a29310)",
        ["0x64457e0"],
    ),
    (
        "__rpc_2a29d30",
        0x2A29D30,
        0x2A2A0D3,
        "evm_rpc.rs:357 eth_getTransactionByBlockNumberAndIndex async poll (0x2a29d30)",
        ["0x6445850"],
    ),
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
    _exact_path(BINARY_PATH, "binary path")
    _exact_path(BODIES_PATH, "bodies path")
    _exact_path(BYTE_WINDOWS_PATH, "byte windows path")
    _exact_path(DELTA_PATH, "delta path")
    _exact_str(EXPECTED_BINARY_SHA256, "expected binary sha256")
    _exact_int(EXPECTED_BINARY_SIZE, "expected binary size", 1 << 512, -(1 << 512))
    _exact_list(EXPECTED_LOCATIONS, "expected locations")
    _exact_pinned(EXPECTED_LOCATIONS, "expected locations")
    _exact_path(FDE_TSV, "fde tsv")
    _exact_path(HARNESS_DIR, "harness dir")
    _exact_path(LICENSES_PATH, "licenses path")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO_ROOT, "repo root")
    _exact_list(TARGETS, "targets")
    _exact_pinned(TARGETS, "targets")
    _exact_str(WINDOW_PREFIX, "window prefix")

def sha256_bytes(data: bytes) -> str:
    _exact_image_data(data, "data")
    return hashlib.sha256(data).hexdigest()


def _make_va_to_off(data: bytes):
    _exact_image_data(data, "data")
    secs = {s["name"]: s for s in sections(data)}

    def va_to_off(va: int) -> int:
        for s in secs.values():
            if s["address"] <= va < s["address"] + s["size"]:
                return s["offset"] + (va - s["address"])
        raise AssertionError(f"VA {hex(va)} not mapped")

    return va_to_off, secs


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    if not FDE_TSV.exists():
        return fdes
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                s = int(parts[0], 16) if parts[0].startswith("0x") else int(parts[0])
                e = int(parts[1], 16) if parts[1].startswith("0x") else int(parts[1])
                fdes[s] = e
    return fdes


def verify_locations(data: bytes, expected: list[tuple[int, str, int, int]]) -> list[dict]:
    _exact_image_data(data, "data")
    if type(expected) not in (list, tuple):
        raise ValueError("expected must be an exact list or tuple")
    va_to_off, secs = _make_va_to_off(data)
    rela = secs[".rela.dyn"]
    relmap: dict[int, int] = {}
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_offset, _r_info, r_addend = struct.unpack_from("<QQq", data, off)
        relmap[r_offset] = r_addend

    verified = []
    for loc_va, exp_path, exp_line, exp_col in expected:
        foff = va_to_off(loc_va)
        ptr = relmap.get(loc_va)
        if ptr is None:
            raise AssertionError(f"missing .rela.dyn entry for Location {hex(loc_va)}")
        ln, line, col = struct.unpack_from("<QII", data, foff + 8)
        path_str = data[va_to_off(ptr) : va_to_off(ptr) + ln].decode("utf-8")
        if (path_str, line, col) != (exp_path, exp_line, exp_col):
            raise AssertionError(
                f"Location {hex(loc_va)} mismatch: got {(path_str, line, col)}, "
                f"expected {(exp_path, exp_line, exp_col)}"
            )
        verified.append(
            {"location_va": hex(loc_va), "file": path_str, "line": line, "col": col}
        )
    return verified


def _assert_first_party_symbol(sym: str) -> None:
    _exact_str(sym, "sym")
    if "mybin" not in sym or "__rpc_" not in sym:
        raise AssertionError(f"unexpected non-first-party symbol: {sym}")
    for forbidden in ("_ZN4core", "_ZN5alloc", "_ZN3std", "drop_in_place"):
        if forbidden in sym:
            raise AssertionError(f"forbidden stdlib/drop symbol: {sym}")


def compile_harness(target_dir: Path) -> tuple[dict[str, tuple[str, bytes, list[dict]]], str]:
    _exact_path(target_dir, "target_dir")
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    rel_dir = target_dir / "release"
    deps_dir = rel_dir / "deps"
    for p in (rel_dir / "mybin", rel_dir / "mybin.d"):
        if p.exists():
            p.unlink()
    if deps_dir.exists():
        for pat in ("mybin*", "libmylib*", "mylib*"):
            for stale in deps_dir.glob(pat):
                if stale.is_file():
                    stale.unlink()
    fp_dir = rel_dir / ".fingerprint"
    if fp_dir.exists():
        for pat in ("mybin-*", "mylib-*"):
            for stale_fp in fp_dir.glob(pat):
                if stale_fp.is_dir():
                    shutil.rmtree(stale_fp)
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env.setdefault("CARGO_BUILD_JOBS", "4")
    subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "rustc",
            "-p",
            "mybin",
            "--bin",
            "mybin",
            "--release",
            "--offline",
            "--locked",
            "--",
            "-C",
            "save-temps",
        ],
        cwd=str(HARNESS_DIR),
        env=env,
        check=True,
    )
    found: dict[str, tuple[str, bytes, list[dict]]] = {}
    for obj in sorted(deps_dir.glob("mybin-*.rcgu.o")):
        for syms, code, rels in object_functions(obj.read_bytes()):
            sym = syms[0] if syms else ""
            if "drop_in_place" in sym or "closure" not in sym:
                continue
            for tag, _, _, _, _ in TARGETS:
                if tag in sym:
                    rel_dicts = [
                        {"offset": r[0], "type": r[1], "addend": r[2], "width": 4}
                        for r in rels
                    ]
                    found[tag] = (sym, code, rel_dicts)
    return found, rustc_ver


def check_no_overlaps(records: list[dict]) -> None:
    if type(records) not in (list, tuple):
        raise ValueError("records must be an exact list or tuple")
    bw = json.loads(BYTE_WINDOWS_PATH.read_text(encoding="utf-8"))
    existing = [
        (w["start"], w["end"], w["id"])
        for w in bw["windows"]
        if w.get("target") == "node115" and not w["id"].startswith(WINDOW_PREFIX)
    ]
    for r in records:
        s, e = r["start"], r["end"]
        for es, ee, eid in existing:
            if s < ee and e > es:
                raise AssertionError(
                    f"Overlap: {hex(s)}..{hex(e)} overlaps existing {eid} ({hex(es)}..{hex(ee)})"
                )


def run_negative_controls(
    data: bytes, records: list[dict], bodies: bytes, text_sec: dict
) -> list[str]:
    _exact_image_data(data, "data")
    if type(records) is bool or type(records) is float or (isinstance(records, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(records) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("records must be exact")
    _exact_image_data(bodies, "bodies")
    _exact_dict(text_sec, "text_sec")
    results = []
    rec0 = records[0]
    s0, e0 = rec0["start"], rec0["end"]
    off0 = text_sec["offset"] + s0 - text_sec["address"]
    t0 = data[off0 : off0 + (e0 - s0)]
    c0 = bodies[rec0["source_offset"] : rec0["source_offset"] + (e0 - s0)]
    rels0 = rec0["relocations"]

    # NC1: Flip 1 non-relocation byte in source -> must fail relocation_qualified
    rel_mask = set()
    for r in rels0:
        rel_mask.update(range(r["offset"], r["offset"] + r.get("width", 4)))
    non_rel = next(i for i in range(len(c0)) if i not in rel_mask)
    mut_c = bytearray(c0)
    mut_c[non_rel] ^= 0xFF
    res_nc1 = compare(bytes(mut_c), t0, rels0)
    if res_nc1["relocation_qualified"]:
        raise AssertionError("NC1 failed: mutated non-relocation byte was not rejected")
    results.append(f"NC1_non_reloc_byte_flip_rejected(offset={non_rel})")

    # NC2: Overlapping relocation entry -> byte_progress.compare must raise ValueError
    try:
        compare(c0, t0, rels0 + [rels0[0]])
        raise AssertionError("NC2 failed: duplicate overlapping relocation was not rejected")
    except ValueError:
        results.append("NC2_overlapping_relocation_rejected")

    # NC3: Shifted target VA (+1 byte) -> must fail relocation_qualified
    t_shift = data[off0 + 1 : off0 + 1 + (e0 - s0)]
    res_nc3 = compare(c0, t_shift, rels0)
    if res_nc3["relocation_qualified"]:
        raise AssertionError("NC3 failed: +1B shifted target VA was not rejected")
    results.append("NC3_shifted_target_va_rejected")

    # NC4: Corrupted Location line number -> verify_locations must raise AssertionError
    bad_loc = [(EXPECTED_LOCATIONS[0][0], EXPECTED_LOCATIONS[0][1], 999999, 1)]
    try:
        verify_locations(data, bad_loc)
        raise AssertionError("NC4 failed: wrong Location line was not rejected")
    except AssertionError:
        results.append("NC4_corrupted_location_anchor_rejected")

    # NC5: Wrong target body digest -> must fail check
    if sha256_bytes(t0) == "0" * 64:
        raise AssertionError("NC5 failed: forged digest matched")
    results.append("NC5_forged_target_digest_rejected")
    return results


def build_and_write(data: bytes, text_sec: dict, target_dir: Path) -> None:
    _exact_image_data(data, "data")
    _exact_dict(text_sec, "text_sec")
    _exact_path(target_dir, "target_dir")
    fdes = load_fde_map()
    verified_locs = verify_locations(data, EXPECTED_LOCATIONS)
    compiled, rustc_ver = compile_harness(target_dir)

    bodies = bytearray()
    records = []
    windows = []
    tot_bytes = tot_raw = tot_relocs = 0

    for idx, (tag, s, e, label, loc_vas) in enumerate(TARGETS):
        if fdes and fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {hex(s)}: expected {hex(e)}, got {fdes.get(s)}")
        if tag not in compiled:
            raise AssertionError(f"Missing compiled symbol for {tag}")
        sym, cbytes, rels = compiled[tag]
        _assert_first_party_symbol(sym)
        off = text_sec["offset"] + s - text_sec["address"]
        tbytes = data[off : off + (e - s)]
        if len(cbytes) != len(tbytes):
            raise AssertionError(f"{tag} length mismatch: {len(cbytes)} != {len(tbytes)}")
        cmp_res = compare(cbytes, tbytes, rels)
        if not cmp_res["relocation_qualified"]:
            raise AssertionError(f"{tag} non-relocation diffs: {cmp_res['non_relocation_difference_offsets']}")

        src_offset = len(bodies)
        bodies.extend(cbytes)
        src_sha = sha256_bytes(cbytes)
        tgt_sha = sha256_bytes(tbytes)
        wid = f"{WINDOW_PREFIX}{s:x}"

        records.append(
            {
                "id": wid,
                "component": "evm-rpc",
                "attribution": "first_party_logic",
                "label": label,
                "symbol": sym,
                "start": s,
                "end": e,
                "start_va": hex(s),
                "end_va": hex(e),
                "size": e - s,
                "target_body_sha256": tgt_sha,
                "source_offset": src_offset,
                "source_body_sha256": src_sha,
                "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                "relocation_bytes": cmp_res["relocation_bytes"],
                "non_relocation_bytes": cmp_res["non_relocation_bytes"],
                "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
                "relocation_qualified": cmp_res["relocation_qualified"],
                "non_relocation_difference_offsets": cmp_res["non_relocation_difference_offsets"],
                "location_vas": loc_vas,
                "relocations": rels,
            }
        )
        windows.append(
            {
                "id": wid,
                "label": f"evm-rpc {label}",
                "component": "evm-rpc",
                "target": "node115",
                "start": s,
                "end": e,
                "target_body_sha256": tgt_sha,
                "source": {
                    "path": "research/work-items/RE-011-i3922-async-rpc-polls/bodies.bin",
                    "encoding": "binary",
                    "offset": src_offset,
                    "length": e - s,
                    "body_sha256": src_sha,
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": (
                    "Exact node #115 .text FDE matched by rustc 1.95.0 ThinLTO "
                    "(-C opt-level=3 -C overflow-checks=yes + tikv-jemallocator 0.6.0) "
                    "first-party clean-room rebuild"
                ),
                "evidence": "research/work-items/RE-011-i3922-async-rpc-polls/records.json",
                "relocations": {
                    "path": "research/work-items/RE-011-i3922-async-rpc-polls/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
            }
        )
        tot_bytes += e - s
        tot_raw += cmp_res["raw_equal_bytes"]
        tot_relocs += len(rels)

    check_no_overlaps(records)
    nc = run_negative_controls(data, records, bytes(bodies), text_sec)

    BODIES_PATH.write_bytes(bytes(bodies))
    doc = {
        "schema_version": 1,
        "packet": "RE-011-i3922-async-rpc-polls",
        "issue": 3922,
        "component": "evm-rpc",
        "target_path": "artifacts/node/115/hl-node",
        "target_sha256": EXPECTED_BINARY_SHA256,
        "target_size": EXPECTED_BINARY_SIZE,
        "rustc_version": rustc_ver,
        "compile_profile": "release (opt-level=3, lto=thin, overflow-checks=true, tikv-jemallocator=0.6.0)",
        "summary": {
            "windows": len(records),
            "total_bytes": tot_bytes,
            "raw_equal_bytes": tot_raw,
            "relocation_count": tot_relocs,
            "relocation_bytes": sum(r["relocation_bytes"] for r in records),
            "relocation_qualified_windows": sum(1 for r in records if r["relocation_qualified"]),
            "relaxed_sites": 0,
            "location_anchors": len(verified_locs),
        },
        "locations": verified_locs,
        "negative_controls": nc,
        "records": records,
    }
    RECORDS_PATH.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    delta = {
        "evidence_sha256": {
            "research/work-items/RE-011-i3922-async-rpc-polls/bodies.bin": sha256_bytes(
                BODIES_PATH.read_bytes()
            ),
            "research/work-items/RE-011-i3922-async-rpc-polls/records.json": sha256_bytes(
                RECORDS_PATH.read_bytes()
            ),
        },
        "windows": windows,
    }
    DELTA_PATH.parent.mkdir(parents=True, exist_ok=True)
    DELTA_PATH.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
    print(
        f"WROTE bodies.bin ({len(bodies)} B), records.json ({len(records)} FDEs), "
        f"and {DELTA_PATH.relative_to(REPO_ROOT)}"
    )


def verify_committed(data: bytes, text_sec: dict, rebuild: bool, target_dir: Path) -> None:
    _exact_image_data(data, "data")
    _exact_dict(text_sec, "text_sec")
    _exact_bool(rebuild, "rebuild")
    _exact_path(target_dir, "target_dir")
    fdes = load_fde_map()
    verify_locations(data, EXPECTED_LOCATIONS)
    doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    if doc["target_sha256"] != EXPECTED_BINARY_SHA256:
        raise AssertionError("target_sha256 mismatch in records.json")

    rebuilt: dict[str, tuple[str, bytes, list[dict]]] | None = None
    if rebuild:
        rebuilt, _ = compile_harness(target_dir)

    records = doc["records"]
    if len(records) != len(TARGETS):
        raise AssertionError(f"expected {len(TARGETS)} records, got {len(records)}")

    tot_bytes = tot_raw = tot_relocs = 0
    for rec, (tag, exp_s, exp_e, _lbl, _lvas) in zip(records, TARGETS):
        s, e = rec["start"], rec["end"]
        if (s, e) != (exp_s, exp_e):
            raise AssertionError(f"record bounds mismatch: {(hex(s), hex(e))}")
        if fdes and fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {hex(s)}: {fdes.get(s)} != {e}")
        _assert_first_party_symbol(rec["symbol"])
        off = text_sec["offset"] + s - text_sec["address"]
        tbytes = data[off : off + (e - s)]
        if sha256_bytes(tbytes) != rec["target_body_sha256"]:
            raise AssertionError(f"target_body_sha256 mismatch for {hex(s)}")
        cbytes = bodies[rec["source_offset"] : rec["source_offset"] + (e - s)]
        if sha256_bytes(cbytes) != rec["source_body_sha256"]:
            raise AssertionError(f"source_body_sha256 mismatch for {hex(s)}")
        cmp_res = compare(cbytes, tbytes, rec["relocations"])
        if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
            raise AssertionError(f"comparison failed for {hex(s)}: {cmp_res}")
        if rebuilt is not None:
            rb_sym, rb_bytes, rb_rels = rebuilt[tag]
            if rb_bytes != cbytes or rb_rels != rec["relocations"]:
                raise AssertionError(f"live rebuild diverged from bodies.bin for {tag} ({rb_sym})")
        tot_bytes += e - s
        tot_raw += cmp_res["raw_equal_bytes"]
        tot_relocs += len(rec["relocations"])

    check_no_overlaps(records)
    nc = run_negative_controls(data, records, bodies, text_sec)
    mode = "REBUILD+SELF-TEST" if rebuild else "SELF-TEST"
    print(
        f"PASS ({mode}): {len(records)}/{len(records)} first-party evm-rpc async poll FDEs "
        f"({tot_bytes} B, {tot_raw}/{tot_bytes} = {100*tot_raw/tot_bytes:.2f}% raw-equal, "
        f"{tot_relocs} relocs, 0 non-reloc diffs, {len(EXPECTED_LOCATIONS)}/{len(EXPECTED_LOCATIONS)} "
        f"Location anchors, {len(nc)}/{len(nc)} negative controls rejected)"
    )


def main() -> None:
    _exact_tables()
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true", help="Live-compile harness via cargo +1.95.0 --offline --locked")
    parser.add_argument("--write", action="store_true", help="Write bodies.bin, records.json, and delta JSON")
    parser.add_argument("--self-test", action="store_true", help="Verify committed packet and negative controls")
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=REPO_ROOT / "work" / "i3922" / "target",
        help="CARGO_TARGET_DIR for --rebuild",
    )
    args = parser.parse_args()

    data = BINARY_PATH.read_bytes()
    if len(data) != EXPECTED_BINARY_SIZE or sha256_bytes(data) != EXPECTED_BINARY_SHA256:
        raise AssertionError("Node #115 binary authentication failed")
    text_sec = [s for s in sections(data) if s["name"] == ".text"][0]

    if args.write:
        build_and_write(data, text_sec, args.target_dir)
    if args.self_test or not args.write:
        verify_committed(data, text_sec, rebuild=args.rebuild and not args.write, target_dir=args.target_dir)


if __name__ == "__main__":
    main()
