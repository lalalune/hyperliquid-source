#!/usr/bin/env python3
"""Verify complete node #115 consensus crate source-path/Location/FDE inventory,
5-variant signing payload serializer (`0x5823db0`), and `try_propose` guards
(`0x2e13ea0`) (`RE-008-node115-consensus-crate-map`).

Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Static binary analysis only; never executes captured binaries.
"""

from __future__ import annotations

import argparse
import bisect
import copy
import hashlib
import json
import re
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

EXPECTED_CONSENSUS_FILES = [
    "node/src/consensus/config.rs",
    "node/src/consensus/execution_state.rs",
    "node/src/consensus/heartbeat_tracker.rs",
    "node/src/consensus/latency_samplers.rs",
    "node/src/consensus/liner.rs",
    "node/src/consensus/mempool.rs",
    "node/src/consensus/network.rs",
    "node/src/consensus/node_ips.rs",
    "node/src/consensus/rpc.rs",
    "node/src/consensus/server.rs",
    "node/src/consensus/signature_tracker.rs",
    "node/src/consensus/signed.rs",
    "node/src/consensus/state.rs",
    "node/src/consensus/timer.rs",
    "node/src/consensus/types.rs",
    "node/src/consensus/validator_set.rs",
    "node/src/consensus/validator_stakes.rs",
]

CORE_FUNCTIONS = [
    ("signed_msg_serialize", 0x5823DB0, 0x58241E1),
    ("var0_block_serialize", 0x5967060, 0x596728E),
    ("var1_vote_serialize", 0x5966B90, 0x5966CC1),
    ("var2_timeout_serialize", 0x5967D90, 0x5967E75),
    ("var3_status_serialize", 0x5B561E0, 0x5B56317),
    ("var4_peer_serialize", 0x5B5B360, 0x5B5B40F),
    ("try_propose", 0x2E13EA0, 0x2E153C9),
    ("proposer_selection", 0x595CB30, 0x595E5B8),
]

WINDOWS = [
    ("msg_ser_jt_dispatch", "signed_msg_serialize", 0x5823DD4, 0x5823DF8),
    ("msg_ser_tags", "signed_msg_serialize", 0x5823F82, 0x582405A),
    ("var1_vote_fields", "var1_vote_serialize", 0x5966BA4, 0x5966C57),
    ("var2_timeout_fields", "var2_timeout_serialize", 0x5967DA2, 0x5967E1F),
    ("try_propose_guards", "try_propose", 0x2E14036, 0x2E140F9),
]

JUMP_TABLES = [
    ("jt_msg_size", 0x935C44, 5, ["0x5823df8", "0x5823f00", "0x5823e67", "0x5823e86", "0x5823e1b"]),
    ("jt_msg_ser", 0x935C58, 5, ["0x5823f82", "0x5824031", "0x5823fdb", "0x5824006", "0x5823fb0"]),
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
    _exact_list(CORE_FUNCTIONS, "core functions")
    _exact_pinned(CORE_FUNCTIONS, "core functions")
    _exact_list(EXPECTED_CONSENSUS_FILES, "expected consensus files")
    _exact_pinned(EXPECTED_CONSENSUS_FILES, "expected consensus files")
    _exact_list(JUMP_TABLES, "jump tables")
    _exact_pinned(JUMP_TABLES, "jump tables")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(ROOT, "root")
    _exact_path(TARGET_BIN, "target bin")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_list(WINDOWS, "windows")
    _exact_pinned(WINDOWS, "windows")

def load_fdes() -> tuple[list[tuple[int, int]], list[int], dict[int, int]]:
    tsv = ROOT / "work/index/node-115-fde.tsv"
    fdes: list[tuple[int, int]] = []
    by_start: dict[int, int] = {}
    with tsv.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                s, e = int(parts[0], 16), int(parts[1], 16)
                fdes.append((s, e))
                by_start[s] = e
    fdes.sort()
    return fdes, [x[0] for x in fdes], by_start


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


def scan_consensus_inventory(
    img: ElfImage, fdes: list[tuple[int, int]], starts: list[int]
) -> dict[str, Any]:
    _exact_obj(img, "img")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    if type(starts) not in (list, tuple):
        raise ValueError("starts must be an exact list or tuple")
    ro = img.secs[".rodata"]
    ro_addr = ro["address"]
    ro_bytes = img.data[ro["offset"] : ro["offset"] + ro["size"]]
    relro = img.secs[".data.rel.ro"]
    relro_addr = relro["address"]
    rela = img.secs[".rela.dyn"]
    rela_bytes = img.data[rela["offset"] : rela["offset"] + rela["size"]]
    text = img.secs[".text"]
    text_addr = text["address"]
    text_bytes = img.data[text["offset"] : text["offset"] + text["size"]]

    def find_fde(va: int) -> tuple[int, int] | None:
        i = bisect.bisect_right(starts, va) - 1
        if i >= 0 and fdes[i][0] <= va < fdes[i][1]:
            return fdes[i]
        return None

    str_entries: dict[tuple[int, int], str] = {}
    for m in re.finditer(rb"node/src/consensus/[a-zA-Z0-9_./-]+\.rs", ro_bytes):
        path_str = m.group(0).decode("ascii")
        str_entries[(ro_addr + m.start(), len(path_str))] = path_str

    str_va_set = {va for va, _ in str_entries}
    loc_map: dict[int, tuple[str, int, int]] = {}
    for off in range(0, len(rela_bytes), 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", rela_bytes, off)
        if r_add in str_va_set and (r_info & 0xFFFFFFFF) == 8:
            if relro_addr <= r_off < relro_addr + relro["size"] - 16:
                ro_off = relro["offset"] + (r_off - relro_addr)
                length, line, col = struct.unpack_from("<QII", img.data, ro_off + 8)
                if (r_add, length) in str_entries:
                    loc_map[r_off] = (str_entries[(r_add, length)], line, col)

    loc_fdes: dict[int, set[tuple[int, int]]] = {va: set() for va in loc_map}
    pos = 1
    limit = len(text_bytes) - 6
    while True:
        i = text_bytes.find(b"\x8d", pos, limit)
        if i == -1:
            break
        pos = i + 1
        if text_bytes[i - 1] in (0x48, 0x4C) and (text_bytes[i + 1] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", text_bytes, i + 2)[0]
            tgt = text_addr + i - 1 + 7 + disp
            if tgt in loc_fdes:
                fde = find_fde(text_addr + i - 1)
                if fde is not None:
                    loc_fdes[tgt].add(fde)

    files_out = []
    all_distinct_fdes: set[tuple[int, int]] = set()
    for (str_va, str_len), fname in sorted(str_entries.items(), key=lambda x: x[1]):
        file_locs = sorted(
            [(loc_va, ln, col) for loc_va, (fn, ln, col) in loc_map.items() if fn == fname],
            key=lambda x: (x[1], x[2], x[0]),
        )
        file_fdes = sorted({fde for loc_va, _, _ in file_locs for fde in loc_fdes[loc_va]})
        all_distinct_fdes.update(file_fdes)
        files_out.append(
            {
                "path": fname,
                "rodata_va": f"0x{str_va:x}",
                "rodata_len": str_len,
                "location_count": len(file_locs),
                "locations": [
                    {"va": f"0x{va:x}", "line": ln, "col": col} for va, ln, col in file_locs
                ],
                "fde_count": len(file_fdes),
                "fdes": [
                    {"start": f"0x{s:x}", "end": f"0x{e:x}", "size": e - s} for s, e in file_fdes
                ],
            }
        )

    return {
        "source_file_count": len(files_out),
        "total_locations": len(loc_map),
        "distinct_fdes": len(all_distinct_fdes),
        "distinct_fde_bytes": sum(e - s for s, e in all_distinct_fdes),
        "files": files_out,
    }


def build_records(img: ElfImage) -> dict[str, Any]:
    _exact_obj(img, "img")
    fdes, starts, by_start = load_fdes()
    inventory = scan_consensus_inventory(img, fdes, starts)

    fn_records = []
    for name, start, end in CORE_FUNCTIONS:
        if by_start.get(start) != end:
            raise ValueError(f"FDE mismatch for {name}: index has {by_start.get(start)} vs 0x{end:x}")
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

    jt_records = []
    for name, va, count, expected_targets in JUMP_TABLES:
        raw = img.read_va(".rodata", va, count * 4)
        targets = [f"0x{va + struct.unpack_from('<i', raw, i * 4)[0]:x}" for i in range(count)]
        if targets != expected_targets:
            raise ValueError(f"jump table {name} at 0x{va:x}: got {targets} != {expected_targets}")
        jt_records.append({"name": name, "va": f"0x{va:x}", "targets": targets})

    return {
        "target_sha256": TARGET_SHA256,
        "capstone_version": capstone.__version__,
        "inventory": inventory,
        "core_functions": fn_records,
        "windows": win_records,
        "jump_tables": jt_records,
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
    inv = records["inventory"]
    wins = {w["name"]: w for w in records["windows"]}
    jts = {j["name"]: j for j in records["jump_tables"]}
    verified: list[str] = []

    def require(label: str, cond: bool, detail: str) -> None:
        if not cond:
            raise AssertionError(f"fact {label} failed: {detail}")
        verified.append(label)

    # 1. All 17 consensus source files mapped with >=1 Location and >=1 FDE each
    got_paths = [f["path"] for f in inv["files"]]
    require(
        "all_17_consensus_files_mapped",
        got_paths == EXPECTED_CONSENSUS_FILES
        and inv["total_locations"] == 115
        and all(f["location_count"] >= 1 and f["fde_count"] >= 1 for f in inv["files"]),
        f"paths={len(got_paths)} locs={inv['total_locations']}",
    )

    # 2. Both 5-variant jump tables in 0x5823db0
    require(
        "msg_ser_5_variant_jump_tables",
        len(jts["jt_msg_size"]["targets"]) == 5
        and len(jts["jt_msg_ser"]["targets"]) == 5
        and jts["jt_msg_ser"]["targets"] == ["0x5823f82", "0x5824031", "0x5823fdb", "0x5824006", "0x5823fb0"],
        str(jts),
    )

    # 3. Exact 1-byte variant tags 0..=4 written by 0x5823db0
    w_tags = wins["msg_ser_tags"]
    t0 = _find_insn(w_tags, "0x5823f8d")
    t1 = _find_insn(w_tags, "0x582403c")
    t2 = _find_insn(w_tags, "0x5823fe6")
    t3 = _find_insn(w_tags, "0x5824011")
    t4 = _find_insn(w_tags, "0x5823fbb")
    require(
        "msg_ser_variant_tag_bytes_0_to_4",
        t0["op_str"].endswith(", 0")
        and t1["op_str"].endswith(", 1")
        and t2["op_str"].endswith(", 2")
        and t3["op_str"].endswith(", 3")
        and t4["op_str"].endswith(", 4"),
        f"{t0} {t1} {t2} {t3} {t4}",
    )

    # 4. Variant 1 (Vote) serializes 20B voter -> 5x varint u64 -> 32B block_hash
    w_v1 = wins["var1_vote_fields"]
    c_addr = _find_insn(w_v1, "0x5966bab")
    c_h256 = _find_insn(w_v1, "0x5966c4c")
    varint_calls = [r for r in w_v1["insns"] if r["mnemonic"] == "call" and r["op_str"] == "0x5822910"]
    require(
        "var1_vote_exact_field_order",
        c_addr["op_str"] == "0x58221e0" and len(varint_calls) == 5 and c_h256["op_str"] == "0x5822260",
        f"addr={c_addr} varints={len(varint_calls)} h256={c_h256}",
    )

    # 5. Variant 2 (Timeout) serializes 20B signer first -> 4x varint u64
    w_v2 = wins["var2_timeout_fields"]
    t_addr = _find_insn(w_v2, "0x5967da9")
    t_varints = [r for r in w_v2["insns"] if r["mnemonic"] == "call" and r["op_str"] == "0x5822910"]
    require(
        "var2_timeout_exact_field_order",
        t_addr["op_str"] == "0x58221e0" and len(t_varints) == 4,
        f"addr={t_addr} varints={len(t_varints)}",
    )

    # 6. try_propose (0x2e13ea0): proposer check (slot 0x64e86f0) + 20B SIMD == self + anti-equivocation + stake set
    w_tp = wins["try_propose_guards"]
    tp_simd = _find_insn(w_tp, "0x2e140b1")
    tp_dup = _find_insn(w_tp, "0x2e140c3")
    tp_jae = _find_insn(w_tp, "0x2e140ca")
    require(
        "try_propose_proposer_and_equivocation_guards",
        tp_simd["op_str"] == "eax, 0xffff"
        and tp_dup["mnemonic"] == "cmp"
        and "[r13 + 0xae0]" in tp_dup["op_str"]
        and tp_jae["mnemonic"] == "jae",
        f"{tp_simd} / {tp_dup} / {tp_jae}",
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

    def mut_drop_file(rec):
        rec["inventory"]["files"].pop()

    def mut_jt_arm(rec):
        rec["jump_tables"][1]["targets"][2] = "0x5823fff"

    def mut_tag_byte(rec):
        for w in rec["windows"]:
            if w["name"] == "msg_ser_tags":
                for r in w["insns"]:
                    if r["va"] == "0x5823fe6":
                        r["op_str"] = "byte ptr [rax + rcx], 9"

    def mut_vote_varints(rec):
        for w in rec["windows"]:
            if w["name"] == "var1_vote_fields":
                for r in w["insns"]:
                    if r["va"] == "0x5966c34":
                        r["op_str"] = "0x5822999"

    def mut_timeout_addr(rec):
        for w in rec["windows"]:
            if w["name"] == "var2_timeout_fields":
                for r in w["insns"]:
                    if r["va"] == "0x5967da9":
                        r["op_str"] = "0x5822260"

    def mut_try_propose_guard(rec):
        for w in rec["windows"]:
            if w["name"] == "try_propose_guards":
                for r in w["insns"]:
                    if r["va"] == "0x2e140ca":
                        r["mnemonic"] = "jb"

    expect_fail("drop_consensus_source_file", mut_drop_file)
    expect_fail("corrupt_msg_ser_jt_arm2", mut_jt_arm)
    expect_fail("corrupt_timeout_tag_byte_2", mut_tag_byte)
    expect_fail("corrupt_vote_varint_count", mut_vote_varints)
    expect_fail("corrupt_timeout_signer_helper", mut_timeout_addr)
    expect_fail("flip_try_propose_equivocation_jae", mut_try_propose_guard)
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
        "source_files_mapped": fresh["inventory"]["source_file_count"],
        "locations_mapped": fresh["inventory"]["total_locations"],
        "distinct_fdes_mapped": fresh["inventory"]["distinct_fdes"],
        "distinct_fde_bytes": fresh["inventory"]["distinct_fde_bytes"],
        "core_functions_verified": len(fresh["core_functions"]),
        "windows_verified": len(fresh["windows"]),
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
