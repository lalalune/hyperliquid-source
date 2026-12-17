#!/usr/bin/env python3
"""Verify node #115 CStaking withdrawal queue (`0x3c3bbd0`, `0x36cb770`, `0x3c3b790`)
(`RE-008-node115-staking-withdrawal-queue`).

Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Static binary analysis only; never executes captured binaries.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

import capstone

ROOT = Path(__file__).resolve().parents[3]
TARGET_BIN = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_DIR = Path(__file__).resolve().parent
RECORDS_PATH = PACKET_DIR / "records.json"

sys.path.insert(0, str(ROOT / "tools"))
import elf_index  # noqa: E402

FUNCTIONS = [
    ("c_staking_queue_withdrawal", 0x3C3BBD0, 0x3C3BF47),
    ("withdrawal_queue_enqueue", 0x36CB770, 0x36CBA51),
    ("c_staking_drain_withdrawals", 0x3C3B790, 0x3C3B8D5),
]

WINDOWS = [
    ("enqueue_max_5_and_balance", "withdrawal_queue_enqueue", 0x36CB7D7, 0x36CB85C),
    ("enqueue_delay_table", "withdrawal_queue_enqueue", 0x36CB893, 0x36CB8AB),
    ("enqueue_push_entry_32b", "withdrawal_queue_enqueue", 0x36CB9ED, 0x36CBA38),
    ("dispatch_long_term_and_bal", "c_staking_queue_withdrawal", 0x3C3BD46, 0x3C3BDB4),
    ("dispatch_tag_141", "c_staking_queue_withdrawal", 0x3C3BEA1, 0x3C3BEB0),
    ("dispatch_call_enqueue", "c_staking_queue_withdrawal", 0x3C3BF0C, 0x3C3BF35),
    ("drain_mature_split", "c_staking_drain_withdrawals", 0x3C3B875, 0x3C3B8C7),
]

RODATA_F64_ANCHORS = [
    ("withdraw_delay_local_mainnet", 0x450D00, 0x4122750000000000, 604800.0),
    ("withdraw_delay_sandbox_testnet", 0x450D08, 0x4072C00000000000, 300.0),
]


class ElfImage:
    def __init__(self, path: Path) -> None:
        _exact_path(path, "path")
        self.data = path.read_bytes()
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        if self.sha256 != TARGET_SHA256:
            raise ValueError(f"target SHA-256 mismatch: {self.sha256}")
        self.secs = {s["name"]: s for s in elf_index.sections(self.data)}

    def read_va(self, section: str, va: int, size: int) -> bytes:
        _exact_str(section, "section")
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        s = self.secs[section]
        start = s["address"]
        end = start + s["size"]
        if not (start <= va and va + size <= end):
            raise ValueError(f"VA range 0x{va:x}..0x{va+size:x} outside {section}")
        off = s["offset"] + (va - start)
        return self.data[off : off + size]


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
    _exact_list(FUNCTIONS, "functions")
    _exact_pinned(FUNCTIONS, "functions")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(RECORDS_PATH, "records path")
    _exact_list(RODATA_F64_ANCHORS, "rodata f64 anchors")
    _exact_pinned(RODATA_F64_ANCHORS, "rodata f64 anchors", allow_float=True)
    _exact_path(ROOT, "root")
    _exact_path(TARGET_BIN, "target bin")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_list(WINDOWS, "windows")
    _exact_pinned(WINDOWS, "windows")

def load_fde_map() -> dict[int, int]:
    tsv = ROOT / "work/index/node-115-fde.tsv"
    out: dict[int, int] = {}
    with tsv.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                out[int(parts[0], 16)] = int(parts[1], 16)
    return out


def disasm_window(img: ElfImage, start: int, end: int) -> tuple[bytes, list[dict[str, Any]]]:
    _exact_obj(img, "img")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    raw = img.read_va(".text", start, end - start)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows: list[dict[str, Any]] = []
    pos = start
    for insn in md.disasm(raw, start):
        if insn.address != pos:
            raise ValueError(f"gap at 0x{pos:x} vs 0x{insn.address:x}")
        rows.append(
            {
                "va": f"0x{insn.address:x}",
                "size": insn.size,
                "bytes": insn.bytes.hex(),
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
            }
        )
        pos += insn.size
    if pos != end:
        raise ValueError(f"window 0x{start:x}..0x{end:x} ended at 0x{pos:x}")
    return raw, rows


def build_records(img: ElfImage) -> dict[str, Any]:
    _exact_obj(img, "img")
    fdes = load_fde_map()
    fn_records = []
    for name, start, end in FUNCTIONS:
        if fdes.get(start) != end:
            raise ValueError(f"FDE mismatch for {name}: index has {fdes.get(start)} vs 0x{end:x}")
        raw = img.read_va(".text", start, end - start)
        fn_records.append(
            {
                "name": name,
                "start": f"0x{start:x}",
                "end": f"0x{end:x}",
                "size": end - start,
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        )

    win_records = []
    for name, fn_name, start, end in WINDOWS:
        raw, rows = disasm_window(img, start, end)
        win_records.append(
            {
                "name": name,
                "function": fn_name,
                "start": f"0x{start:x}",
                "end": f"0x{end:x}",
                "size": end - start,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "insns": rows,
            }
        )

    rodata_records = []
    for name, va, bits, _ in RODATA_F64_ANCHORS:
        raw = img.read_va(".rodata", va, 8)
        got_bits = struct.unpack("<Q", raw)[0]
        got_val = struct.unpack("<d", raw)[0]
        if got_bits != bits:
            raise ValueError(f"rodata f64 {name} at 0x{va:x}: got 0x{got_bits:x} != 0x{bits:x}")
        rodata_records.append(
            {
                "name": name,
                "va": f"0x{va:x}",
                "u64_hex": f"0x{got_bits:016x}",
                "f64": got_val,
            }
        )

    return {
        "target_sha256": TARGET_SHA256,
        "capstone_version": capstone.__version__,
        "functions": fn_records,
        "windows": win_records,
        "rodata_f64": rodata_records,
    }


def _find_insn(win: dict[str, Any], va_hex: str) -> dict[str, Any]:
    _exact_dict(win, "win")
    _exact_str(va_hex, "va_hex")
    for row in win["insns"]:
        if row["va"] == va_hex:
            return row
    raise AssertionError(f"missing instruction {va_hex} in window {win['name']}")


def check_facts(records: dict[str, Any]) -> list[str]:
    _exact_dict(records, "records")
    wins = {w["name"]: w for w in records["windows"]}
    ro = {r["name"]: r for r in records["rodata_f64"]}
    verified: list[str] = []

    def require(label: str, cond: bool, detail: str) -> None:
        if not cond:
            raise AssertionError(f"fact {label} failed: {detail}")
        verified.append(label)

    # 1. Max 5 concurrent withdrawals per user (cmp [rax+8], 4 -> 0x143)
    w_e = wins["enqueue_max_5_and_balance"]
    r_143 = _find_insn(w_e, "0x36cb7d7")
    r_cap4 = _find_insn(w_e, "0x36cb7db")
    require(
        "enqueue_max_5_concurrent_143",
        r_143["op_str"] == "cx, 0x143" and r_cap4["op_str"] == "qword ptr [rax + 8], 4",
        f"{r_143} / {r_cap4}",
    )

    # 2. Checked sum pending + amount <= liquid_balance else 0x142
    r_add = _find_insn(w_e, "0x36cb844")
    r_142 = _find_insn(w_e, "0x36cb852")
    require(
        "enqueue_checked_balance_142",
        r_add["mnemonic"] == "add" and r_142["op_str"] == "cx, 0x142",
        f"{r_add} / {r_142}",
    )

    # 3. 2-entry withdrawal delay table at 0x450d00 (604800s Local/Mainnet, 300s Sandbox/Testnet)
    w_d = wins["enqueue_delay_table"]
    r_cmp = _find_insn(w_d, "0x36cb898")
    r_ld = _find_insn(w_d, "0x36cb8a6")
    require(
        "enqueue_delay_table_7d_300s",
        r_cmp["op_str"] == "bpl, 2"
        and "[rdx + rax*8]" in r_ld["op_str"]
        and ro["withdraw_delay_local_mainnet"]["f64"] == 604800.0
        and ro["withdraw_delay_sandbox_testnet"]["f64"] == 300.0,
        f"{r_cmp} / {r_ld}",
    )

    # 4. 32-byte queue entry push (shl rcx, 5) + 0x1a2 OK + 0xc3 overflow
    w_p = wins["enqueue_push_entry_32b"]
    r_shl = _find_insn(w_p, "0x36cb9f5")
    r_ok = _find_insn(w_p, "0x36cba16")
    r_c3 = _find_insn(w_p, "0x36cba32")
    require(
        "enqueue_32b_entry_ok_and_c3",
        r_shl["op_str"] == "rcx, 5" and r_ok["op_str"] == "cx, 0x1a2" and r_c3["op_str"] == "cx, 0xc3",
        f"{r_shl} / {r_ok} / {r_c3}",
    )

    # 5. Long-term staking lockup guard (0x141) and balance guard (0x142) in 0x3c3bbd0
    w_lt = wins["dispatch_long_term_and_bal"]
    w_141 = wins["dispatch_tag_141"]
    r_d142 = _find_insn(w_lt, "0x3c3bdaa")
    r_d141 = _find_insn(w_141, "0x3c3bea6")
    require(
        "dispatch_long_term_141_and_bal_142",
        "0x141" in r_d141["op_str"] and "0x142" in r_d142["op_str"],
        f"{r_d141} / {r_d142}",
    )

    # 6. Dispatch calls 0x36cb770 and drain updates pending (+0x268) & balances (+0x228)
    w_ce = wins["dispatch_call_enqueue"]
    w_dr = wins["drain_mature_split"]
    r_call = _find_insn(w_ce, "0x3c3bf30")
    r_dr1 = _find_insn(w_dr, "0x3c3b87f")
    r_dr2 = _find_insn(w_dr, "0x3c3b8c2")
    require(
        "dispatch_to_enqueue_and_drain_helpers",
        r_call["op_str"] == "0x36cb770" and r_dr1["op_str"] == "0x3d70460" and r_dr2["op_str"] == "0x3d5dfb0",
        f"{r_call} / {r_dr1} / {r_dr2}",
    )

    return verified


def run_negative_controls(records: dict[str, Any]) -> list[dict[str, str]]:
    _exact_dict(records, "records")
    controls = []

    def expect_fail(name: str, mutator) -> None:
        corrupted = copy.deepcopy(records)
        mutator(corrupted)
        try:
            check_facts(corrupted)
        except AssertionError as exc:
            msg = str(exc)
            rejected_by = msg.split(" ")[1] if len(msg.split(" ")) > 1 else msg
            controls.append({"control": name, "rejected_by": rejected_by})
            return
        raise AssertionError(f"negative control {name} unexpectedly passed")

    def mut_cap5(rec):
        for w in rec["windows"]:
            if w["name"] == "enqueue_max_5_and_balance":
                for r in w["insns"]:
                    if r["va"] == "0x36cb7db":
                        r["op_str"] = "qword ptr [rax + 8], 9"

    def mut_7d(rec):
        for r in rec["rodata_f64"]:
            if r["name"] == "withdraw_delay_local_mainnet":
                r["f64"] = 86400.0

    def mut_300s(rec):
        for r in rec["rodata_f64"]:
            if r["name"] == "withdraw_delay_sandbox_testnet":
                r["f64"] = 60.0

    def mut_141(rec):
        for w in rec["windows"]:
            if w["name"] == "dispatch_tag_141":
                for r in w["insns"]:
                    if r["va"] == "0x3c3bea6":
                        r["op_str"] = "word ptr [rax], 0x140"

    def mut_c3(rec):
        for w in rec["windows"]:
            if w["name"] == "enqueue_push_entry_32b":
                for r in w["insns"]:
                    if r["va"] == "0x36cba32":
                        r["op_str"] = "cx, 0xc4"

    def mut_enqueue_call(rec):
        for w in rec["windows"]:
            if w["name"] == "dispatch_call_enqueue":
                for r in w["insns"]:
                    if r["va"] == "0x3c3bf30":
                        r["op_str"] = "0x36cb999"

    expect_fail("corrupt_max_5_concurrent_withdrawals", mut_cap5)
    expect_fail("corrupt_mainnet_7d_delay", mut_7d)
    expect_fail("corrupt_testnet_300s_delay", mut_300s)
    expect_fail("corrupt_long_term_tag_141", mut_141)
    expect_fail("corrupt_overflow_tag_c3", mut_c3)
    expect_fail("corrupt_enqueue_callee", mut_enqueue_call)
    return controls


def verify_all(generate: bool = False) -> dict[str, Any]:
    _exact_bool(generate, "generate")
    _exact_tables()
    img = ElfImage(TARGET_BIN)
    fresh = build_records(img)
    if generate:
        RECORDS_PATH.write_text(json.dumps(fresh, indent=2) + "\n", encoding="utf-8")
    else:
        existing = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        if existing != fresh:
            raise AssertionError("records.json does not match live node #115 binary")
    facts = check_facts(fresh)
    controls = run_negative_controls(fresh)
    return {
        "target_sha256": TARGET_SHA256,
        "functions_verified": len(fresh["functions"]),
        "total_function_bytes": sum(f["size"] for f in fresh["functions"]),
        "windows_verified": len(fresh["windows"]),
        "window_bytes": sum(w["size"] for w in fresh["windows"]),
        "rodata_f64_anchors": len(fresh["rodata_f64"]),
        "facts_verified": len(facts),
        "negative_controls_passed": len(controls),
        "negative_controls": controls,
    }


def main() -> int:
    _exact_tables()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--generate", action="store_true", help="regenerate records.json from node #115")
    args = ap.parse_args()
    summary = verify_all(generate=args.generate)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
